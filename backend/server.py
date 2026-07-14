from fastapi import FastAPI, APIRouter, UploadFile, File, HTTPException, Form
from fastapi.responses import FileResponse
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import re
import io
import json
import shutil
import zipfile
import logging
import asyncio
import tempfile
import difflib
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Optional, Any
import uuid

from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

UPLOADS_DIR = ROOT_DIR / 'uploads'
UPLOADS_DIR.mkdir(exist_ok=True)

ANTHROPIC_API_KEY = os.environ.get('ANTHROPIC_API_KEY', '')
GEMINI_API_KEY    = os.environ.get('GEMINI_API_KEY', '')
OPENAI_API_KEY    = os.environ.get('OPENAI_API_KEY', '')
GROQ_API_KEY      = os.environ.get('GROQ_API_KEY', '')

# Round-robin provider rotation — incremented on every llm_json_call so each
# consecutive chunk starts from a different provider, spreading TPM/RPM load
# evenly across all 4 APIs instead of hammering Claude on every call.
_provider_index: int = 0

# MongoDB
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

app = FastAPI(title="SentinelAI - Autonomous Security & QA Testing")
api_router = APIRouter(prefix="/api")

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("sentinel")

# ---------- Models ----------

class Vulnerability(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    severity: str  # critical | high | medium | low
    owasp: str = ""
    cwe: str = ""
    file: str = ""
    line: Optional[int] = None
    snippet: str = ""
    description: str
    impact: str = ""
    fix_recommendation: str

class TestCase(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    kind: str  # positive | negative
    category: str  # unit | integration | security | ui
    title: str
    steps: List[str] = []
    expected: str = ""

class FileFix(BaseModel):
    path: str
    original: str
    patched: str
    diff: str

class Scan(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    source_type: str  # zip | github
    source_ref: str = ""
    status: str = "uploaded"  # uploaded | analyzing | completed | fixing | fixed | error
    error: str = ""
    architecture_summary: str = ""
    languages: List[str] = []
    file_count: int = 0
    total_lines: int = 0
    vulnerabilities: List[Vulnerability] = []
    test_cases: List[TestCase] = []
    fixes: List[FileFix] = []
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: str = ""
    fixed_at: str = ""


# ---------- Helpers ----------

CODE_EXTS = {'.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.rb', '.php',
             '.cs', '.cpp', '.c', '.h', '.rs', '.kt', '.swift', '.sql', '.sh',
             '.html', '.css', '.vue', '.svelte', '.yml', '.yaml', '.json',
             '.xml', '.env', '.dockerfile', '.tf'}
IGNORE_DIRS = {'.git', 'node_modules', 'dist', 'build', '__pycache__', '.next',
               '.venv', 'venv', 'target', '.idea', '.vscode', 'coverage'}
MAX_FILE_BYTES = 100_000
MAX_TOTAL_BYTES = 800_000


def scan_dir(root: Path) -> List[dict]:
    files = []
    for p in root.rglob('*'):
        if p.is_dir():
            continue
        rel = p.relative_to(root)
        parts = set(rel.parts)
        if parts & IGNORE_DIRS:
            continue
        if p.stat().st_size > MAX_FILE_BYTES:
            continue
        ext = p.suffix.lower()
        if ext not in CODE_EXTS and p.name.lower() not in ('dockerfile', 'makefile', '.env'):
            continue
        try:
            content = p.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        files.append({
            'path': str(rel).replace('\\', '/'),
            'size': p.stat().st_size,
            'lines': content.count('\n') + 1,
            'ext': ext,
            'content': content,
        })
    return files


def build_context(files: List[dict]) -> str:
    parts = []
    total = 0
    priority = ('server.py', 'app.py', 'main.py', 'index.js', 'app.js',
                'server.js', 'index.ts', 'app.ts', 'package.json',
                'requirements.txt', 'dockerfile', '.env')
    files_sorted = sorted(files, key=lambda f: (0 if f['path'].lower().endswith(priority) else 1, f['path']))
    for f in files_sorted:
        header = f"\n\n===== FILE: {f['path']} =====\n"
        chunk = header + f['content']
        if total + len(chunk) > MAX_TOTAL_BYTES:
            room = MAX_TOTAL_BYTES - total - len(header)
            if room > 500:
                parts.append(header + f['content'][:room] + "\n... [TRUNCATED] ...")
                total = MAX_TOTAL_BYTES
            continue
        parts.append(chunk)
        total += len(chunk)
    return ''.join(parts)


def detect_languages(files: List[dict]) -> List[str]:
    ext_to_lang = {'.py': 'Python', '.js': 'JavaScript', '.jsx': 'React',
                   '.ts': 'TypeScript', '.tsx': 'React/TS', '.java': 'Java',
                   '.go': 'Go', '.rb': 'Ruby', '.php': 'PHP', '.cs': 'C#',
                   '.cpp': 'C++', '.c': 'C', '.rs': 'Rust', '.kt': 'Kotlin',
                   '.swift': 'Swift', '.html': 'HTML', '.css': 'CSS',
                   '.vue': 'Vue', '.svelte': 'Svelte', '.sql': 'SQL',
                   '.sh': 'Shell', '.tf': 'Terraform'}
    langs = set()
    for f in files:
        if f['ext'] in ext_to_lang:
            langs.add(ext_to_lang[f['ext']])
    return sorted(langs)


def extract_json(text: str) -> Any:
    text = text.strip()
    try:
        return json.loads(text)
    except Exception:
        pass
    m = re.search(r"```(?:json)?\s*(\{.*\}|\[.*\])\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except Exception:
            pass
    for start_char, end_char in (('{', '}'), ('[', ']')):
        i = text.find(start_char)
        if i >= 0:
            depth = 0
            for j in range(i, len(text)):
                if text[j] == start_char:
                    depth += 1
                elif text[j] == end_char:
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(text[i:j+1])
                        except Exception:
                            break
    raise ValueError("No JSON found in LLM response")


async def llm_json_call(system: str, prompt: str, session_id: str, max_tokens: int = 16000) -> Any:
    """
    Calls LLM providers using a round-robin rotation so each consecutive call
    starts from the next provider in the sequence, spreading TPM/RPM load
    evenly across all 4 APIs:

      Rotation 0 → Claude  → Gemini → OpenAI → Groq
      Rotation 1 → Gemini  → OpenAI → Groq   → Claude
      Rotation 2 → OpenAI  → Groq   → Claude  → Gemini
      Rotation 3 → Groq    → Claude → Gemini  → OpenAI
      Rotation 4 → Claude  → ...  (repeats)

    If the primary provider for this call fails (rate-limit, error, no key),
    it automatically falls back through the remaining providers in order.
    """
    global _provider_index

    PLACEHOLDER = (
        '', 'your_anthropic_api_key_here', 'your_gemini_api_key_here',
        'your_openai_api_key_here', 'your_groq_api_key_here',
    )

    # Determine this call's starting provider and advance the global counter
    start_idx = _provider_index % 4
    _provider_index += 1

    ALL_PROVIDERS = ["claude", "gemini", "openai", "groq"]
    # Rotate the provider list so we start from start_idx
    ordered_providers = ALL_PROVIDERS[start_idx:] + ALL_PROVIDERS[:start_idx]

    logger.info(
        f"[{session_id}] Provider rotation #{_provider_index - 1}: "
        f"order = {' → '.join(p.capitalize() for p in ordered_providers)}"
    )

    errors: dict = {}

    for provider in ordered_providers:

        # ── Claude (Anthropic) ───────────────────────────────────────────────
        if provider == "claude":
            if ANTHROPIC_API_KEY and ANTHROPIC_API_KEY not in PLACEHOLDER:
                try:
                    import anthropic
                    ac = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)

                    def call_claude():
                        return ac.messages.create(
                            model="claude-3-5-sonnet-20240620",
                            max_tokens=min(max_tokens, 8192),
                            system=system,
                            messages=[{"role": "user", "content": prompt}],
                        )

                    response = await asyncio.to_thread(call_claude)
                    text = response.content[0].text
                    logger.info(f"[{session_id}] Claude succeeded.")
                    return extract_json(text)
                except Exception as e:
                    errors["Claude"] = str(e)
                    logger.warning(f"[{session_id}] Claude failed: {e} — trying next provider.")
            else:
                errors["Claude"] = "Key not set or is a placeholder"
                logger.info(f"[{session_id}] Claude skipped (no key). Trying next provider.")

        # ── Gemini (Google) ──────────────────────────────────────────────────
        elif provider == "gemini":
            if GEMINI_API_KEY and GEMINI_API_KEY not in PLACEHOLDER:
                try:
                    from google import genai
                    gc = genai.Client(api_key=GEMINI_API_KEY)

                    def call_gemini():
                        return gc.models.generate_content(
                            model="gemini-2.0-flash",
                            contents=f"{system}\n\n{prompt}",
                        )

                    response = await asyncio.to_thread(call_gemini)
                    text = response.text
                    logger.info(f"[{session_id}] Gemini succeeded.")
                    return extract_json(text)
                except Exception as e:
                    errors["Gemini"] = str(e)
                    logger.warning(f"[{session_id}] Gemini failed: {e} — trying next provider.")
            else:
                errors["Gemini"] = "Key not set or is a placeholder"
                logger.info(f"[{session_id}] Gemini skipped (no key). Trying next provider.")

        # ── OpenAI (GPT-4o) ──────────────────────────────────────────────────
        elif provider == "openai":
            if OPENAI_API_KEY and OPENAI_API_KEY not in PLACEHOLDER:
                try:
                    from openai import OpenAI
                    oa = OpenAI(api_key=OPENAI_API_KEY)

                    def call_openai():
                        return oa.chat.completions.create(
                            model="gpt-4o",
                            max_tokens=min(max_tokens, 16_384),
                            messages=[
                                {"role": "system", "content": system},
                                {"role": "user",   "content": prompt},
                            ],
                        )

                    response = await asyncio.to_thread(call_openai)
                    text = response.choices[0].message.content
                    logger.info(f"[{session_id}] OpenAI succeeded.")
                    return extract_json(text)
                except Exception as e:
                    errors["OpenAI"] = str(e)
                    logger.warning(f"[{session_id}] OpenAI failed: {e} — trying next provider.")
            else:
                errors["OpenAI"] = "Key not set or is a placeholder"
                logger.info(f"[{session_id}] OpenAI skipped (no key). Trying next provider.")

        # ── Groq (FREE tier — no credit card needed) ─────────────────────────
        # Get a free key at https://console.groq.com
        elif provider == "groq":
            if GROQ_API_KEY and GROQ_API_KEY not in PLACEHOLDER:
                try:
                    from openai import OpenAI as _OAI  # Groq is OpenAI-compatible
                    groq = _OAI(
                        api_key=GROQ_API_KEY,
                        base_url="https://api.groq.com/openai/v1",
                    )

                    def call_groq():
                        # Groq free tier has a strict 12,000 TPM limit.
                        # ~12k tokens is approx 48,000 characters.
                        # We aggressively truncate the prompt just for Groq to prevent 413 errors.
                        groq_prompt = prompt
                        if len(groq_prompt) > 40_000:
                            groq_prompt = groq_prompt[:40_000] + "\n\n... [TRUNCATED FOR GROQ FREE TIER LIMIT] ..."

                        return groq.chat.completions.create(
                            model="llama-3.3-70b-versatile",
                            max_tokens=2000,  # Also reduce max output tokens to save TPM
                            messages=[
                                {"role": "system", "content": system},
                                {"role": "user",   "content": groq_prompt},
                            ],
                        )

                    response = await asyncio.to_thread(call_groq)
                    text = response.choices[0].message.content
                    logger.info(f"[{session_id}] Groq succeeded.")
                    return extract_json(text)
                except Exception as e:
                    errors["Groq"] = str(e)
                    logger.warning(f"[{session_id}] Groq failed: {e}")
            else:
                errors["Groq"] = "Key not set or is a placeholder (free key at https://console.groq.com)"
                logger.info(f"[{session_id}] Groq skipped (no key).")

    # ── All providers in this rotation failed ─────────────────────────────────
    summary = " | ".join(f"{p}: {msg}" for p, msg in errors.items())
    raise RuntimeError(
        f"All LLM providers failed ({summary}). "
        "Get a FREE Groq key at https://console.groq.com and add it as "
        "GROQ_API_KEY in backend/.env, then restart the server."
    )


# ---------- Analysis prompts ----------

SUMMARY_SYSTEM = (
    "You are a code summarization bot. Your job is to read source code files and output a strict JSON object containing file summaries."
)

SUMMARY_PROMPT_TMPL = """Analyze the following files. For each file, provide a 2-sentence summary of what it does, and a boolean flag `is_high_risk` set to true ONLY if the file contains authentication, database queries, cryptography, external API calls, or security-sensitive logic.

Output exact JSON schema (a single object containing a list of files):
{{
  "files": [
    {{
      "path": "file/path",
      "summary": "2-sentence summary here.",
      "is_high_risk": true
    }}
  ]
}}

===== FILES =====
{context}
"""

ANALYSIS_SYSTEM = (
    "You are SentinelAI, a Principal Security Engineer and Lead QA Architect with 25+ years of experience in "
    "DevSecOps, application security, and autonomous testing. You analyze codebases with forensic precision to "
    "identify vulnerabilities (OWASP Top 10, CWE, secret leaks, logic flaws), architectural risks, and design "
    "comprehensive test suites. You NEVER fabricate line numbers or file paths — cite only what you see. "
    "Always respond in valid JSON matching the requested schema. No markdown, no prose outside JSON."
)

ANALYSIS_PROMPT_TMPL = """Analyze the following codebase and produce a JSON object with this exact schema:

{{
  "architecture_summary": "3-6 sentence overview of what this app does, its stack, and its main components",
  "vulnerabilities": [
    {{
      "title": "short title",
      "severity": "critical|high|medium|low",
      "owasp": "e.g. A03:2021-Injection or empty string",
      "cwe": "e.g. CWE-89 or empty string",
      "file": "relative path from repo root",
      "line": <integer or null>,
      "snippet": "the exact vulnerable code (maximum of 10 lines)",
      "description": "what the flaw is and why it is dangerous",
      "impact": "concrete exploit/consequence",
      "fix_recommendation": "specific step-by-step fix with example code"
    }}
  ],
  "test_cases": [
    {{
      "kind": "positive|negative",
      "category": "unit|integration|security|ui",
      "title": "descriptive test title",
      "steps": ["step 1", "step 2", "..."],
      "expected": "expected outcome"
    }}
  ]
}}

Guidelines:
- Return between 5 and 20 real vulnerabilities. If truly none exist, return an empty array.
- Cover: injection, auth flaws, cryptography, hardcoded secrets, insecure deserialization, SSRF, XSS, CSRF, IDOR, dependency risks, misconfig, logging gaps.
- Return 8-15 diverse test cases (mix of positive/negative, categories).
- File paths must match those in the provided listing EXACTLY.
- Output MUST be a single JSON object, no prose, no fences.

===== FILE LISTING =====
{listing}

===== CODEBASE =====
{context}
"""


FIX_SYSTEM = (
    "You are SentinelAI's auto-remediation engine. You rewrite source files to patch identified vulnerabilities "
    "while preserving existing functionality and coding style. You produce complete, working file contents — "
    "not diffs. Always output valid JSON as specified."
)

FIX_PROMPT_TMPL = """Given the following files and vulnerabilities, produce patched versions.

Rules:
- Only rewrite files that need changes to fix a vulnerability.
- Preserve unrelated code, imports, comments, and formatting.
- Fix ALL vulnerabilities listed.
- Do NOT introduce breaking behavioral changes; keep public API and function signatures the same.
- If a vulnerability requires a new import or helper, add it inline in the file.

Output JSON schema (single object):
{{
  "patched_files": [
    {{
      "path": "relative/path/from/repo/root",
      "content": "full new file content"
    }}
  ],
  "notes": "1-3 sentences summarizing what changed"
}}

===== VULNERABILITIES =====
{vulns}

===== ORIGINAL FILES =====
{files_block}
"""


def make_diff(original: str, patched: str, path: str) -> str:
    diff = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
        n=3,
    )
    return ''.join(diff)


# ---------- Storage helpers ----------

async def save_scan(scan: Scan):
    doc = json.loads(scan.model_dump_json())
    await db.scans.replace_one({"id": scan.id}, doc, upsert=True)


async def load_scan(scan_id: str) -> Scan:
    doc = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    return Scan(**doc)


def scan_root(scan_id: str) -> Path:
    return UPLOADS_DIR / scan_id / "original"


def patched_root(scan_id: str) -> Path:
    return UPLOADS_DIR / scan_id / "patched"


# ---------- Routes ----------

@api_router.get("/")
async def root():
    return {"service": "SentinelAI", "status": "online"}


@api_router.get("/scans")
async def list_scans():
    docs = await db.scans.find({}, {"_id": 0}).sort("created_at", -1).to_list(200)
    for d in docs:
        d.pop("fixes", None)
    return docs


@api_router.get("/scans/{scan_id}")
async def get_scan(scan_id: str):
    scan = await load_scan(scan_id)
    return json.loads(scan.model_dump_json())


@api_router.delete("/scans/{scan_id}")
async def delete_scan(scan_id: str):
    await db.scans.delete_one({"id": scan_id})
    shutil.rmtree(UPLOADS_DIR / scan_id, ignore_errors=True)
    return {"deleted": scan_id}


@api_router.post("/scans/upload")
async def upload_zip(file: UploadFile = File(...), name: Optional[str] = Form(None)):
    if not file.filename.lower().endswith('.zip'):
        raise HTTPException(status_code=400, detail="Only .zip files accepted")
    scan = Scan(name=name or file.filename.rsplit('.', 1)[0], source_type="zip", source_ref=file.filename)
    target = scan_root(scan.id)
    target.mkdir(parents=True, exist_ok=True)
    data = await file.read()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for member in z.namelist():
                dest = (target / member).resolve()
                if not str(dest).startswith(str(target.resolve())):
                    continue
                if member.endswith('/'):
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with z.open(member) as src, open(dest, 'wb') as out:
                        shutil.copyfileobj(src, out)
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid zip file")

    files = scan_dir(target)
    scan.file_count = len(files)
    scan.total_lines = sum(f['lines'] for f in files)
    scan.languages = detect_languages(files)
    await save_scan(scan)
    return json.loads(scan.model_dump_json())


class GithubReq(BaseModel):
    url: str
    name: Optional[str] = None


@api_router.post("/scans/github")
async def clone_github(req: GithubReq):
    url = req.url.strip()
    if not (url.startswith("http://") or url.startswith("https://")) or "github.com" not in url:
        raise HTTPException(status_code=400, detail="Provide a valid GitHub HTTPS URL")
    if not url.endswith('.git'):
        url_git = url.rstrip('/') + '.git'
    else:
        url_git = url
    name = req.name or url.rstrip('/').split('/')[-1].replace('.git', '')
    scan = Scan(name=name, source_type="github", source_ref=url)
    target = scan_root(scan.id)
    target.mkdir(parents=True, exist_ok=True)
    try:
        from git import Repo
        await asyncio.to_thread(Repo.clone_from, url_git, str(target), depth=1)
    except ImportError:
        raise HTTPException(status_code=500, detail="GitPython not installed")
    except Exception as e:
        shutil.rmtree(UPLOADS_DIR / scan.id, ignore_errors=True)
        raise HTTPException(status_code=400, detail=f"Failed to clone repo: {e}")

    files = scan_dir(target)
    scan.file_count = len(files)
    scan.total_lines = sum(f['lines'] for f in files)
    scan.languages = detect_languages(files)
    await save_scan(scan)
    return json.loads(scan.model_dump_json())


@api_router.get("/scans/{scan_id}/files")
async def list_files(scan_id: str):
    root = scan_root(scan_id)
    if not root.exists():
        raise HTTPException(status_code=404, detail="Scan files not found")
    files = scan_dir(root)
    return [{"path": f["path"], "size": f["size"], "lines": f["lines"], "ext": f["ext"]} for f in files]


@api_router.get("/scans/{scan_id}/file")
async def get_file(scan_id: str, path: str, patched: bool = False):
    root = patched_root(scan_id) if patched else scan_root(scan_id)
    p = (root / path).resolve()
    if not str(p).startswith(str(root.resolve())) or not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    try:
        content = p.read_text(encoding='utf-8', errors='ignore')
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {"path": path, "content": content}


@api_router.post("/scans/{scan_id}/analyze")
async def analyze(scan_id: str):
    scan = await load_scan(scan_id)
    root = scan_root(scan_id)
    if not root.exists():
        raise HTTPException(status_code=404, detail="Scan files missing")

    scan.status = "analyzing"
    await save_scan(scan)

    try:
        files = scan_dir(root)
        
        # --- MAP: Summarization & Triage ---
        logger.info(f"[{scan_id}] Starting Map phase (Summarization & Triage)...")
        # Chunk for map phase (batch size ~ 35,000 bytes)
        map_chunks = []
        current_map = []
        current_size = 0
        for f in files:
            if current_size + f['size'] > 35_000 and current_map:
                map_chunks.append(current_map)
                current_map = [f]
                current_size = f['size']
            else:
                current_map.append(f)
                current_size += f['size']
        if current_map:
            map_chunks.append(current_map)
            
        high_risk_files = []
        arch_summaries = []
        
        for i, chunk in enumerate(map_chunks):
            context = build_context(chunk)
            prompt = SUMMARY_PROMPT_TMPL.format(context=context)
            
            logger.info(f"[{scan_id}] Summarizing chunk {i+1}/{len(map_chunks)} (size: {sum(f['size'] for f in chunk)} bytes)")
            
            retry_count = 0
            max_retries = 3
            while retry_count < max_retries:
                try:
                    data = await llm_json_call(
                        SUMMARY_SYSTEM, 
                        prompt, 
                        session_id=f"{scan_id}-map-c{i+1}", 
                        max_tokens=4000
                    )
                    
                    if not isinstance(data, dict):
                        raise ValueError(f"LLM returned a {type(data).__name__} instead of a dict. Retrying with next provider.")
                        
                    summaries = data.get("files", [])
                    for s in summaries:
                        if s.get("is_high_risk"):
                            high_risk_files.append(s.get("path"))
                        arch_summaries.append(s.get("summary", ""))
                    break
                except Exception as e:
                    if "All LLM providers failed" in str(e):
                        retry_count += 1
                        if retry_count >= max_retries:
                            raise RuntimeError(f"Map phase failed on chunk {i+1} after {max_retries} retries.") from e
                        logger.warning(f"[{scan_id}] All providers rate-limited on chunk {i+1}. Waiting 65s before retry...")
                        await asyncio.sleep(65)
                    else:
                        raise
                        
        logger.info(f"[{scan_id}] Map phase done. Identified {len(high_risk_files)} high-risk files out of {len(files)} total files.")
        
        # --- REDUCE: Deep Dive QA & Security Audit ---
        # Filter files to only high-risk ones
        if not high_risk_files:
            logger.info(f"[{scan_id}] No high-risk files identified. Falling back to core files for basic analysis.")
            priority_names = ('server.py', 'app.py', 'main.py', 'index.js', 'app.js', 'package.json')
            deep_dive_files = [f for f in files if f['path'].split('/')[-1] in priority_names]
            if not deep_dive_files:
                deep_dive_files = files[:3]
        else:
            # We want to match exactly the 'path' as output by LLM. To be safe, check if any file ends with that path.
            deep_dive_files = [f for f in files if any(f['path'].endswith(hrp.lstrip('/')) for hrp in high_risk_files)]
            if not deep_dive_files:
                deep_dive_files = files[:3]
            
        logger.info(f"[{scan_id}] Proceeding to Deep Dive with {len(deep_dive_files)} files.")
        
        # Re-chunk for deep dive
        dd_chunks = []
        current_dd = []
        current_size = 0
        for f in deep_dive_files:
            if current_size + f['size'] > 35_000 and current_dd:
                dd_chunks.append(current_dd)
                current_dd = [f]
                current_size = f['size']
            else:
                current_dd.append(f)
                current_size += f['size']
        if current_dd:
            dd_chunks.append(current_dd)
            
        all_vulns = []
        all_tests = []
        
        for i, chunk in enumerate(dd_chunks):
            listing = "\n".join(f"- {f['path']} ({f['lines']} lines)" for f in chunk)
            context = build_context(chunk)
            prompt = ANALYSIS_PROMPT_TMPL.format(listing=listing, context=context)
            
            logger.info(f"[{scan_id}] Deep Dive chunk {i+1}/{len(dd_chunks)}...")

            retry_count = 0
            while retry_count < max_retries:
                try:
                    data = await llm_json_call(
                        ANALYSIS_SYSTEM, 
                        prompt, 
                        session_id=f"{scan_id}-dd-c{i+1}", 
                        max_tokens=8192
                    )
                    
                    if not isinstance(data, dict):
                        raise ValueError(f"LLM returned a {type(data).__name__} instead of a dict. Retrying...")
                        
                    raw_vulns = data.get("vulnerabilities", []) or []
                    raw_tests = data.get("test_cases", []) or []
                    
                    all_vulns.extend([Vulnerability(**{k: v for k, v in x.items() if k in Vulnerability.model_fields}) for x in raw_vulns])
                    all_tests.extend([TestCase(**{k: v for k, v in x.items() if k in TestCase.model_fields}) for x in raw_tests])
                    break
                except Exception as e:
                    if "All LLM providers failed" in str(e):
                        retry_count += 1
                        if retry_count >= max_retries:
                            raise RuntimeError(f"Deep Dive failed on chunk {i+1} after {max_retries} retries.") from e
                        logger.warning(f"[{scan_id}] All providers rate-limited on chunk {i+1}. Waiting 65s before retry...")
                        await asyncio.sleep(65)
                    else:
                        raise

        # Merge results
        scan.architecture_summary = " ".join(filter(None, arch_summaries))[:1500]  # keep up to 1500 chars of arch summary
        
        # Deduplicate vulnerabilities by title and file
        seen = set()
        deduped_vulns = []
        for v in all_vulns:
            key = f"{v.title}:{v.file}:{v.line}"
            if key not in seen:
                seen.add(key)
                deduped_vulns.append(v)
                
        scan.vulnerabilities = deduped_vulns
        scan.test_cases = all_tests
        scan.status = "completed"
        scan.completed_at = datetime.now(timezone.utc).isoformat()
        
        logger.info(f"[{scan_id}] Analysis complete! Found {len(deduped_vulns)} vulns and {len(all_tests)} tests across {len(chunks)} chunks.")
        
    except Exception as e:
        logger.exception("Analysis failed")
        scan.status = "error"
        scan.error = str(e)

    await save_scan(scan)
    return json.loads(scan.model_dump_json())


@api_router.post("/scans/{scan_id}/fix")
async def auto_fix(scan_id: str):
    scan = await load_scan(scan_id)
    if not scan.vulnerabilities:
        raise HTTPException(status_code=400, detail="No vulnerabilities to fix. Run analyze first.")

    scan.status = "fixing"
    await save_scan(scan)

    try:
        affected_paths = {v.file for v in scan.vulnerabilities if v.file}
        root = scan_root(scan_id)
        files_block_parts = []
        total = 0
        for p in affected_paths:
            fp = (root / p).resolve()
            if not str(fp).startswith(str(root.resolve())) or not fp.exists():
                continue
            try:
                content = fp.read_text(encoding='utf-8', errors='ignore')
            except Exception:
                continue
            chunk = f"\n\n===== FILE: {p} =====\n{content}"
            if total + len(chunk) > MAX_TOTAL_BYTES:
                break
            files_block_parts.append(chunk)
            total += len(chunk)

        vulns_json = json.dumps([v.model_dump() for v in scan.vulnerabilities], indent=2)
        prompt = FIX_PROMPT_TMPL.format(vulns=vulns_json, files_block=''.join(files_block_parts))
        data = await llm_json_call(FIX_SYSTEM, prompt, session_id=f"fix-{scan_id}", max_tokens=20000)

        # Guard: LLM sometimes returns a bare list instead of the expected
        # {patched_files, notes} object.
        if not isinstance(data, dict):
            raise ValueError(
                f"LLM returned a {type(data).__name__} instead of a dict "
                "for the fix response. Check LLM output."
            )
        patched = data.get("patched_files", []) or []
        pdir = patched_root(scan_id)
        if pdir.exists():
            shutil.rmtree(pdir)
        shutil.copytree(root, pdir)

        fixes: List[FileFix] = []
        for pf in patched:
            rel = pf.get("path", "").lstrip('/')
            new_content = pf.get("content", "")
            if not rel:
                continue
            orig_path = (root / rel).resolve()
            new_path = (pdir / rel).resolve()
            if not str(new_path).startswith(str(pdir.resolve())):
                continue
            new_path.parent.mkdir(parents=True, exist_ok=True)
            original_content = ""
            if orig_path.exists():
                try:
                    original_content = orig_path.read_text(encoding='utf-8', errors='ignore')
                except Exception:
                    original_content = ""
            new_path.write_text(new_content, encoding='utf-8')
            diff = make_diff(original_content, new_content, rel)
            fixes.append(FileFix(path=rel, original=original_content, patched=new_content, diff=diff))

        scan.fixes = fixes
        scan.status = "fixed"
        scan.fixed_at = datetime.now(timezone.utc).isoformat()
    except Exception as e:
        logger.exception("Fix failed")
        scan.status = "error"
        scan.error = str(e)

    await save_scan(scan)
    return json.loads(scan.model_dump_json())


@api_router.get("/scans/{scan_id}/download")
async def download_patched(scan_id: str):
    pdir = patched_root(scan_id)
    if not pdir.exists():
        raise HTTPException(status_code=404, detail="No patched output. Run /fix first.")
    tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
    tmp.close()
    zip_path = tmp.name
    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
        for f in pdir.rglob('*'):
            if f.is_file():
                zf.write(f, arcname=f.relative_to(pdir))
    return FileResponse(zip_path, media_type='application/zip', filename=f"sentinelai-patched-{scan_id[:8]}.zip")


@api_router.get("/scans/{scan_id}/stats")
async def scan_stats(scan_id: str):
    scan = await load_scan(scan_id)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in scan.vulnerabilities:
        sev = (v.severity or "low").lower()
        if sev in counts:
            counts[sev] += 1
    return {"counts": counts, "total": sum(counts.values()), "test_count": len(scan.test_cases)}


# ---------- App wiring ----------

app.include_router(api_router)
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
