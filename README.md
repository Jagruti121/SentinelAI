# SentinelAI — Autonomous Security & QA Testing Platform

Forensic-grade vulnerability scanner with AI-powered auto-remediation.  
**Archetype 4 — Swiss & High-Contrast / Forensic Brutalism**

---

## Stack

| Layer     | Tech                                |
|-----------|-------------------------------------|
| Frontend  | React 18, React Router, TanStack Query |
| Backend   | FastAPI, Motor (async MongoDB)      |
| AI        | Claude Sonnet via emergentintegrations |
| Database  | MongoDB                             |

---

## Quick Start

### 1. Backend

```bash
cd backend
pip install -r requirements.txt
# Edit .env → set EMERGENT_LLM_KEY and MONGO_URL
uvicorn server:app --host 0.0.0.0 --port 8001 --reload
```

### 2. Frontend

```bash
cd frontend
npm install
npm start
```

Open [http://localhost:3000](http://localhost:3000)

---

## Environment Variables

### backend/.env
```
MONGO_URL="mongodb://localhost:27017"
DB_NAME="sentinelai"
CORS_ORIGINS="*"
EMERGENT_LLM_KEY=sk-emergent-...
```

### frontend/.env
```
REACT_APP_BACKEND_URL=http://localhost:8001
```

---

## Features

- **ZIP & GitHub ingestion** — upload a zip archive or clone a public GitHub repo
- **AI-powered analysis** — Claude scans for OWASP Top 10, CWEs, secret leaks, and more
- **Auto-remediation** — one-click "Fix Vulnerabilities" generates patched files
- **Diff viewer** — line-by-line syntax-highlighted diff of every patched file
- **Test case generation** — unit, integration, security, and UI test cases
- **Download patched zip** — get the fixed codebase as a zip

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | /api/scans | List all scans |
| POST | /api/scans/upload | Upload ZIP |
| POST | /api/scans/github | Clone GitHub repo |
| GET | /api/scans/{id} | Get scan detail |
| POST | /api/scans/{id}/analyze | Run AI analysis |
| POST | /api/scans/{id}/fix | Auto-remediate |
| GET | /api/scans/{id}/download | Download patched zip |
| DELETE | /api/scans/{id} | Delete scan |
