import os
import re
import json
import zlib
import struct
import hashlib
import traceback
from typing import Optional
import httpx
from fastapi import FastAPI, UploadFile, File, Form, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="MikroTik AI Config Analyzer & Repair")
templates = Jinja2Templates(directory="templates")

ENV_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
ENV_BASE_URL = os.getenv("AI_BASE_URL", "https://api.apixoai.online/v1").strip()


# ==========================================
# ENGINE EKSTRAKTOR FILE .BACKUP MIKROTIK
# ==========================================
def rc4_crypt(data: bytes, key: bytes) -> bytes:
    """Implementasi stream cipher RC4 untuk mendekripsi payload .backup RouterOS."""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]

    i = j = 0
    out = bytearray(len(data))
    for idx, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[idx] = byte ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)


def extract_readable_strings(raw_bytes: bytes, min_len: int = 4) -> list[str]:
    """Menarik string ASCII yang terbaca dari database biner RouterOS."""
    pattern = rb"[ -~]{" + str(min_len).encode() + rb",}"
    matches = re.findall(pattern, raw_bytes)
    seen = set()
    results = []
    for m in matches:
        s = m.decode("utf-8", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            results.append(s)
    return results


def parse_mikrotik_backup(file_bytes: bytes, password: str = "", lang: str = "id") -> dict:
    """Mendekripsi, mendekompresi zlib, dan memetakan modul dari file .backup."""
    is_en = lang.lower() == "en"
    logs = []

    if len(file_bytes) < 12:
        raise ValueError(
            "File size is too small for MikroTik .backup format."
            if is_en
            else "Ukuran file terlalu kecil untuk format .backup MikroTik."
        )

    magic = struct.unpack("<I", file_bytes[:4])[0]
    logs.append(
        f"[HEADER] Magic bytes detected: 0x{magic:08X} ({len(file_bytes)} bytes)"
        if is_en
        else f"[HEADER] Magic bytes terdeteksi: 0x{magic:08X} ({len(file_bytes)} bytes)"
    )

    payload_offset = 8 if (magic & 0xFFFF) == 0x88AC else 0
    encrypted_payload = file_bytes[payload_offset:]

    pwd_bytes = password.encode("utf-8") if password else b""
    sha1_digest = hashlib.sha1(pwd_bytes).digest()
    if is_en:
        logs.append(f"[CRYPTO] SHA-1 key derivation completed (Password: {'Yes' if password else 'Default/Empty'})")
    else:
        logs.append(f"[CRYPTO] Derivasi kunci SHA-1 selesai (Password: {'Ya' if password else 'Default/Kosong'})")

    candidates = [
        ("RC4 Decrypted (Offset 8)", rc4_crypt(encrypted_payload, sha1_digest)),
        ("RC4 Decrypted (Full)", rc4_crypt(file_bytes, sha1_digest)),
        ("Raw Unencrypted", encrypted_payload),
    ]

    decompressed_data = None
    for label, candidate in candidates:
        for offset in range(min(64, len(candidate))):
            if candidate[offset:offset + 2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
                try:
                    decompressed_data = zlib.decompress(candidate[offset:])
                    if is_en:
                        logs.append(
                            f"[ZLIB] Decompression succeeded via {label} at offset {offset} -> {len(decompressed_data)} bytes"
                        )
                    else:
                        logs.append(
                            f"[ZLIB] Dekompresi berhasil via {label} pada offset {offset} -> {len(decompressed_data)} bytes"
                        )
                    break
                except zlib.error:
                    continue
        if decompressed_data:
            break

    if not decompressed_data:
        if is_en:
            logs.append("[WARN] Zlib stream not found (wrong password or legacy format). Running raw string carving...")
        else:
            logs.append("[WARN] Stream zlib tidak ditemukan (password salah atau format legacy). Menjalankan string carving mentah...")
        decompressed_data = candidates[0][1]

    modules = {}
    module_matches = list(re.finditer(rb"([a-zA-Z0-9_\-/]+\.(?:dat|idx))", decompressed_data))

    if module_matches:
        if is_en:
            logs.append(f"[CARVER] Found {len(module_matches)} internal RouterOS module references.")
        else:
            logs.append(f"[CARVER] Ditemukan {len(module_matches)} referensi modul internal RouterOS.")
        for idx, match in enumerate(module_matches):
            mod_name = match.group(1).decode("utf-8", errors="ignore")
            start = match.end()
            end = module_matches[idx + 1].start() if idx + 1 < len(module_matches) else len(decompressed_data)
            chunk = decompressed_data[start:end]
            strings = extract_readable_strings(chunk)
            if strings:
                modules.setdefault(mod_name, []).extend(strings)
    else:
        modules["general_dump.dat"] = extract_readable_strings(decompressed_data)

    header_banner = (
        "# === MIKROTIK .BACKUP BINARY EXTRACTION RESULT ==="
        if is_en
        else "# === HASIL EKSTRAKSI BINER MIKROTIK .BACKUP ==="
    )
    formatted_lines = [header_banner]
    for mod_name, items in modules.items():
        formatted_lines.append(f"\n=== MODULE: {mod_name} ===")
        formatted_lines.extend(items[:150])

    extracted_text = "\n".join(formatted_lines)
    if is_en:
        logs.append(f"[DONE] Extraction complete: {len(modules)} modules, {len(extracted_text)} characters.")
    else:
        logs.append(f"[DONE] Ekstraksi selesai: {len(modules)} modul, {len(extracted_text)} karakter.")

    return {
        "extracted_text": extracted_text,
        "modules_count": len(modules),
        "logs": logs,
    }


def extract_quick_telemetry(text: str, lang: str = "id") -> dict:
    """Ekstraksi cepat informasi dasar konfigurasi sebelum dikirim ke AI."""
    is_en = lang.lower() == "en"
    ros_match = re.search(r"RouterOS\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text, re.IGNORECASE)
    ips = list(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", text)))
    risky_services = []
    for svc in ["telnet", "ftp", "www", "api", "api-ssl"]:
        if re.search(rf"\b{svc}\b", text, re.IGNORECASE):
            risky_services.append(svc)

    return {
        "routeros_version": ros_match.group(1) if ros_match else ("Not detected" if is_en else "Tidak terdeteksi"),
        "ip_addresses": ips[:15],
        "risky_services_detected": risky_services,
        "line_count": len(text.splitlines()),
    }


# ==========================================
# UNIVERSAL AI CALLER (APIXOAI / DEEPSEEK / OPENAI-COMPATIBLE)
# ==========================================
def sanitize_text_for_ai(text: str, max_chars: int = 25000) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return cleaned[:max_chars]


async def call_openai_compatible(
    base_url: str,
    api_key: str,
    model_name: str,
    prompt: str,
    system_instruction: Optional[str] = None,
    json_mode: bool = False,
    temperature: float = 0.2,
) -> str:
    """Memanggil endpoint OpenAI-compatible (ApixoAI, DeepSeek Official, OpenRouter, dll.)."""
    clean_url = base_url.strip().rstrip("/")
    if not clean_url.startswith("http://") and not clean_url.startswith("https://"):
        clean_url = "https://" + clean_url

    url = f"{clean_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    messages = []
    if system_instruction:
        messages.append({"role": "system", "content": system_instruction})
    messages.append({"role": "user", "content": prompt})

    body = {
        "model": model_name,
        "messages": messages,
    }

    is_reasoning_model = any(k in model_name.lower() for k in ["reasoner", "r1", "o1", "o3"])
    if not is_reasoning_model:
        body["temperature"] = temperature
        if json_mode:
            body["response_format"] = {"type": "json_object"}

    print(f"[AI REQUEST] Endpoint: {url} | Model: {model_name}")

    async with httpx.AsyncClient(timeout=180.0) as client:
        resp = await client.post(url, headers=headers, json=body)

        if resp.status_code == 400 and "response_format" in body:
            print("[AI WARN] Gateway menolak response_format, mengulang tanpa response_format...")
            body.pop("response_format", None)
            resp = await client.post(url, headers=headers, json=body)

        if resp.status_code >= 400:
            raise RuntimeError(f"HTTP {resp.status_code} dari {url}: {resp.text}")

        data = resp.json()
        return data["choices"][0]["message"]["content"]


# ==========================================
# ENDPOINT API & HALAMAN WEB
# ==========================================
@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.post("/api/extract")
async def api_extract(
    file: UploadFile = File(...),
    password: str = Form(""),
    lang: str = Form("id"),
):
    content = await file.read()
    filename = file.filename or "uploaded_file"
    is_en = lang.lower() == "en"

    if filename.lower().endswith(".backup"):
        try:
            result = parse_mikrotik_backup(content, password=password, lang=lang)
            telemetry = extract_quick_telemetry(result["extracted_text"], lang=lang)
            return JSONResponse({
                "status": "success",
                "source_type": "Extracted Binary .backup",
                "filename": filename,
                "config_text": result["extracted_text"],
                "logs": result["logs"],
                "telemetry": telemetry,
            })
        except Exception as e:
            traceback.print_exc()
            err_prefix = "Failed to extract .backup: " if is_en else "Gagal mengekstrak .backup: "
            raise HTTPException(status_code=400, detail=f"{err_prefix}{str(e)}")
    else:
        text = content.decode("utf-8", errors="ignore")
        telemetry = extract_quick_telemetry(text, lang=lang)
        log_msg = (
            f"[TEXT] Text file '{filename}' loaded successfully ({len(text)} characters)."
            if is_en
            else f"[TEXT] File teks '{filename}' berhasil dimuat ({len(text)} karakter)."
        )
        return JSONResponse({
            "status": "success",
            "source_type": "RSC / Text Config",
            "filename": filename,
            "config_text": text,
            "logs": [log_msg],
            "telemetry": telemetry,
        })


class ModelsRequest(BaseModel):
    api_key: str
    base_url: str = "https://api.apixoai.online/v1"


@app.post("/api/models")
async def api_list_models(payload: ModelsRequest):
    """Mengambil daftar model yang tersedia langsung dari endpoint /v1/models."""
    clean_url = payload.base_url.strip().rstrip("/")
    if not clean_url.startswith("http://") and not clean_url.startswith("https://"):
        clean_url = "https://" + clean_url

    url = f"{clean_url}/models"
    headers = {"Authorization": f"Bearer {payload.api_key.strip()}"}

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=headers)
            if resp.status_code >= 400:
                raise HTTPException(status_code=resp.status_code, detail=resp.text)
            data = resp.json()
            models = sorted([item["id"] for item in data.get("data", []) if "id" in item])
            return JSONResponse({"models": models})
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch models: {str(e)}")


class AnalyzeRequest(BaseModel):
    config_text: str
    source_type: str = "RSC / Text Config"
    api_key: Optional[str] = None
    base_url: Optional[str] = "https://api.apixoai.online/v1"
    model: Optional[str] = "deepseek-chat"
    lang: Optional[str] = "id"


@app.post("/api/analyze")
async def api_analyze(payload: AnalyzeRequest):
    active_key = (payload.api_key or "").strip() or ENV_API_KEY
    active_url = (payload.base_url or "").strip() or ENV_BASE_URL
    active_model = (payload.model or "").strip()
    is_en = (payload.lang or "id").lower() == "en"

    if not active_key:
        raise HTTPException(
            status_code=400,
            detail="API Key is empty! Please enter your API Key in the top bar."
            if is_en
            else "API Key masih kosong! Silakan masukkan API Key secara manual di kolom atas.",
        )
    if not active_model:
        raise HTTPException(
            status_code=400,
            detail="Model is not selected! Click 'Load Models' or enter a model name."
            if is_en
            else "Nama model belum dipilih! Klik tombol 'Muat Model' atau ketik nama model.",
        )

    safe_config = sanitize_text_for_ai(payload.config_text, max_chars=25000)

    if is_en:
        prompt = f"""
You are a Senior MikroTik Network & Security Engineer (MTCNA/MTCRE/MTCSE).
Analyze the following MikroTik configuration (Source: {payload.source_type}).
If the source comes from 'Extracted Binary .backup', reconstruct the configuration context from the extracted .dat/.idx module fragments.

MANDATORY: Respond ONLY with a valid JSON object WITHOUT opening/closing text and WITHOUT markdown backticks, using this exact structure:
{{
  "health_score": 75,
  "summary": "summary of router security and performance condition in English",
  "findings": [
    {{
      "severity": "Critical",
      "category": "Firewall",
      "title": "short issue title",
      "description": "technical impact explanation",
      "recommendation": "mitigation steps"
    }}
  ],
  "repair_script_rsc": "# complete and valid RouterOS CLI (.rsc) repair script"
}}

ROUTER CONFIGURATION:
{safe_config}
"""
    else:
        prompt = f"""
Anda adalah Senior MikroTik Network & Security Engineer (MTCNA/MTCRE/MTCSE).
Analisis konfigurasi MikroTik berikut (Sumber: {payload.source_type}).
Jika sumber berasal dari 'Extracted Binary .backup', rekonstruksi konteks konfigurasi dari pecahan modul .dat/.idx yang ada.

WAJIB: Berikan output HANYA berupa objek JSON valid TANPA teks pembuka/penutup dan TANPA markdown backticks, dengan struktur persis:
{{
  "health_score": 75,
  "summary": "ringkasan kondisi keamanan dan performa router dalam bahasa Indonesia",
  "findings": [
    {{
      "severity": "Kritis",
      "category": "Firewall",
      "title": "judul masalah singkat",
      "description": "penjelasan dampak teknis",
      "recommendation": "langkah mitigasi"
    }}
  ],
  "repair_script_rsc": "# script CLI RouterOS (.rsc) lengkap dan valid"
}}

KONFIGURASI ROUTER:
{safe_config}
"""

    try:
        raw_text = await call_openai_compatible(
            base_url=active_url,
            api_key=active_key,
            model_name=active_model,
            prompt=prompt,
            json_mode=True,
            temperature=0.2,
        )
        raw_text = raw_text.strip()
        raw_text = re.sub(r"<think>[\s\S]*?</think>", "", raw_text).strip()
        raw_text = re.sub(r"^```(?:json)?\s*", "", raw_text)
        raw_text = re.sub(r"\s*```$", "", raw_text)

        json_match = re.search(r"\{[\s\S]*\}", raw_text)
        if json_match:
            raw_text = json_match.group(0)

        result_json = json.loads(raw_text)
        return JSONResponse(result_json)
    except json.JSONDecodeError as je:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"JSON Parse Error from AI: {str(je)}")
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"AI API Error: {str(e)}")


class ChatRequest(BaseModel):
    message: str
    config_text: str
    api_key: Optional[str] = None
    base_url: Optional[str] = "https://api.apixoai.online/v1"
    model: Optional[str] = "deepseek-chat"
    lang: Optional[str] = "id"


@app.post("/api/chat")
async def api_chat(payload: ChatRequest):
    active_key = (payload.api_key or "").strip() or ENV_API_KEY
    active_url = (payload.base_url or "").strip() or ENV_BASE_URL
    active_model = (payload.model or "").strip()
    is_en = (payload.lang or "id").lower() == "en"

    if not active_key:
        raise HTTPException(
            status_code=400,
            detail="API Key is empty! Please enter your API Key in the top bar."
            if is_en
            else "API Key masih kosong! Silakan masukkan API Key secara manual di kolom atas.",
        )

    safe_config = sanitize_text_for_ai(payload.config_text, max_chars=20000)

    if is_en:
        system_instruction = (
            "You are an expert MikroTik NOC Assistant. Answer the user's question in English based on the "
            "loaded router configuration. Provide accurate, secure, and clean RouterOS CLI commands."
        )
        full_prompt = f"ROUTER CONFIGURATION:\n{safe_config}\n\nUSER QUESTION:\n{payload.message}"
    else:
        system_instruction = (
            "Anda adalah Asisten NOC MikroTik ahli. Jawab pertanyaan pengguna dalam bahasa Indonesia berdasarkan konfigurasi "
            "router yang sedang dimuat. Berikan perintah CLI RouterOS yang akurat, aman, dan rapi."
        )
        full_prompt = f"KONFIGURASI ROUTER:\n{safe_config}\n\nPERTANYAAN USER:\n{payload.message}"

    try:
        reply_text = await call_openai_compatible(
            base_url=active_url,
            api_key=active_key,
            model_name=active_model,
            prompt=full_prompt,
            system_instruction=system_instruction,
            json_mode=False,
            temperature=0.3,
        )
        reply_text = re.sub(r"<think>[\s\S]*?</think>", "", reply_text).strip()
        return JSONResponse({"reply": reply_text})
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"AI Chat Error: {str(e)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
