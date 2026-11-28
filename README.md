# MikroTik AI Config Analyzer & Repair (v1.1)

**Binary `.backup` Extractor + Artificial Intelligence Security Auditor & Auto-Repair Tool**

A web-based network engineering utility built with **Python (FastAPI)** and **HTML/Tailwind CSS** designed to decrypt, decompress, and extract Mikrup` files as well as plain-text `.rsc`oTik RouterOS binary `.back exports, followed by automated security auditing, vulnerability scoring, CLI repair script generation, and interactive NOC troubleshooting powered by AI (DeepSeek, Gemini, and OpenAI-compatible endpoints).

---

## ✨ Key Features

- **Binary `.backup` Decryption & Extraction Engine:**
  - Automatically derives SHA-1 keys (supports both unencrypted/empty-password and password-protected `.backup` files).
  - Performs RC4 stream cipher decryption, Zlib decompression, and internal RouterOS module carving (`.dat` / `.idx`).
  - Extracts human-readable configuration parameters and quick router telemetry (RouterOS version, CIDR IP addresses, and exposed/risky services).
- **AI-Powered Security Audit & Auto-Repair:**
  - Evaluates firewall rules, exposed management services (`telnet`, `ftp`, `www`, `api`), DNS open resolver risks, and routing hygiene.
  - Generates a **Health Score (0–100)**, categorized security findings (*Critical, Warning, Info*), and a ready-to-import **`mikrotik_repair.rsc`** CLI script.
- **Interactive MikroTik NOC Assistant:**
  - Built-in context-aware AI chat assistant to help engineers generate custom `mangle`, `queue`, `firewall`, or `failover` CLI rules based on the loaded router configuration.
- **Flexible AI Provider & Manual API Key Support:**
  - Works out of the box with OpenAI-compatible gateways (`https://api.apixoai.online/v1`), **DeepSeek Official API**, or any custom `/v1` endpoint.
  - Supports manual API Key input directly in the web UI (stored securely in browser `localStorage`—no mandatory `.env` setup required) with one-click **`/v1/models`** auto-discovery.
- **Modern Bilingual & Theme-Adaptive UI:**
  - Instant **English (`EN`) / Indonesian (`ID`)** language toggle (including backend Python extractor logs and AI responses).
  - **Light & Dark Mode** support with persistent browser preferences.

---

## 🛠️ Tech Stack

- **Backend:** Python 3.10+, FastAPI, Uvicorn, HTTPX, Jinja2, Python-Dotenv
- **Cryptography & Parsing:** `hashlib` (SHA-1), custom RC4 implementation, `zlib`, `struct`, `re`
- **Frontend:** HTML5, Tailwind CSS (CDN), Vanilla JavaScript (`localStorage` state persistence)

---

## 📁 Project Structure

```text
mikrotik-ai-analyzer/
├── app.py                  # FastAPI backend, .backup decryptor & AI proxy engine
├── requirements.txt        # Python dependencies
├── .env                    # (Optional) Default API Key & Base URL configuration
├── README.md               # Project documentation
└── templates/
    └── index.html          # Responsive NOC Web Interface

    
