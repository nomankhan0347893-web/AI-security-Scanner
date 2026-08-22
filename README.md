# AI Security Scanner Agent 🛡️

An intelligent, multi-agent automated cybersecurity configuration auditor and reporting engine built with **LangGraph**, **FastAPI**, **Mistral AI**, **Nuclei**, and **React (Vite + Tailwind CSS)**.

---

## 🌟 Key Features

- **Multi-Agent Orchestration (LangGraph):**
  - 🔐 **Authorization Agent:** Verifies DNS/HTTP target ownership and handles test domains.
  - 🧠 **Orchestrator Agent:** Coordinates task distribution and workflow state.
  - 🔍 **Reconnaissance Agent:** Identifies technologies, web server signatures, public SSL certificates, and missing HTTP headers.
  - ⚡ **Vulnerability Scanning Agent:** Executes non-blocking baseline security checks powered by **Nuclei Engine v3**.
  - ⚖️ **Triage & Analysis Agent:** Evaluates raw scanner findings against evidence, eliminates false positives, and calculates official **CVSS v3.1** vector strings and base scores.
  - 📝 **Reporting Agent:** Generates executive Markdown & PDF security assessment reports.
- **Real-Time Live Pipeline UI:** Real-time Server-Sent Events (SSE) progress streaming directly in the React frontend.
- **Executive PDF Export:** High-fidelity native vector PDF generation with corporate styling, CVSS scoring tables, and zero raw markdown artifacts.

---

## 🏗️ Architecture Overview

```
[ Frontend: React + Vite + Tailwind CSS ]
                   |  (SSE & REST API)
                   v
[ Backend: FastAPI Engine ]
                   |
[ LangGraph State Workflow Pipeline ]
  1. Authorization  ──>  2. Orchestrator
                               │
                               ▼
                        3. Reconnaissance
                               │
                               ▼
                        4. Vulnerability Scanning (Nuclei Engine)
                               │
                               ▼
                        5. Triage & CVSS Scoring (FIRST.org spec)
                               │
                               ▼
                        6. Executive Reporting (Mistral AI / Markdown / PDF)
```

---

## 🚀 Getting Started

### Prerequisites
- **Python 3.10+**
- **Node.js 18+**
- **Nuclei CLI** (Installed and in system PATH or at `C:\tools\nuclei\nuclei.exe`)

---

### 1. Backend Setup

```bash
cd backend

# Create and activate virtual environment (optional)
python -m venv venv
# Windows:
.\venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env and insert your MISTRAL_API_KEY
```

Run the backend server:
```bash
uvicorn app.main:app --reload --port 8000
```
- API Docs (Swagger UI): `http://127.0.0.1:8000/docs`

---

### 2. Frontend Setup

```bash
cd frontend

# Install Node dependencies
npm install

# Start development server
npm run dev
```
- Frontend Web App: `http://localhost:5173/`

---

## 📋 Technology Stack

- **Backend:** FastAPI, LangGraph, LangChain, Mistral AI, Pydantic, CVSS-v3
- **Frontend:** React 18, Vite, Tailwind CSS, Lucide Icons, Marked, React-Markdown
- **Scanner Core:** ProjectDiscovery Nuclei Engine
- **Communication:** Server-Sent Events (SSE) & RESTful JSON

---

## 📄 License
MIT License. Created for security auditing, defensive assessment, and authorized testing.
