# main.py — CyberShield FastAPI Backend
# Run with: uvicorn main:app --reload --port 8000
# Install:  pip install fastapi uvicorn python-multipart

from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from datetime import datetime
import os
import re

app = FastAPI(title="CyberShield AI Backend", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── STORAGE ───────────────────────────────────
SANDBOX = "sandbox"
os.makedirs(SANDBOX, exist_ok=True)

cases: dict = {}
blocked_sources: list = []
sms_reports: list = []
stats = {"active": 0, "terminated": 0, "fraud": 0, "total": 0}

# ─── MODELS ────────────────────────────────────
class PhoneRequest(BaseModel):
    number: str

class SmsRequest(BaseModel):
    text: str

class EmailRequest(BaseModel):
    text: str

class UrlRequest(BaseModel):
    url: str

class FileScanRequest(BaseModel):
    filename: str

class TerminateRequest(BaseModel):
    filename: str
    source: str = ""

# ─── AI CLASSIFIER ─────────────────────────────
PHISHING_KEYWORDS = [
    "win", "prize", "bank", "urgent", "login", "verify", "password",
    "gift", "click here", "claim", "otp", "suspended", "account",
    "free", "congratulations", "lucky", "selected", "act now",
    "limited time", "confirm your", "bit.ly", "tinyurl", "transfer",
    "bitcoin", "wallet", "lottery", "reward", "kyc"
]
HIGH_RISK_EXTS   = [".exe", ".bat", ".vbs", ".ps1", ".apk", ".msi", ".scr", ".com", ".pif"]
MEDIUM_RISK_EXTS = [".js", ".jar", ".dmg", ".iso", ".zip", ".rar", ".7z", ".docm", ".xlsm"]

def classify_sms(text: str) -> dict:
    text_lower = text.lower()
    score = 0
    patterns = []

    for kw in PHISHING_KEYWORDS:
        if kw in text_lower:
            score += 12
            patterns.append(kw)

    # URL in SMS
    if re.search(r'https?://[^\s]+', text):
        score += 10
        patterns.append("contains URL")

    # Short link shorteners
    if any(s in text_lower for s in ["bit.ly", "tinyurl", "t.co", "goo.gl", "ow.ly"]):
        score += 20
        patterns.append("shortened URL")

    # Urgency + OTP combo
    if "otp" in text_lower or re.search(r'\b\d{4,6}\b', text):
        score += 15
        patterns.append("OTP/code extraction")

    score = min(score, 100)
    verdict = "Fraud Detected" if score >= 60 else ("Suspicious" if score >= 30 else "Safe")
    return {"result": verdict, "riskScore": score, "patterns": list(set(patterns))}

def classify_phone(number: str) -> dict:
    score = 0
    patterns = []

    if "000" in number:
        score += 40
        patterns.append("repeated zeros")
    if number.startswith("+0"):
        score += 30
        patterns.append("invalid country code")
    digits = re.sub(r'\D', '', number)
    if len(digits) < 7:
        score += 50
        patterns.append("too short")
    if len(digits) > 15:
        score += 20
        patterns.append("too long")

    score = min(score, 100)
    return {"result": "Fraud Detected" if score >= 50 else "Safe", "riskScore": score, "patterns": patterns}

def classify_file(filename: str) -> dict:
    name_lower = filename.lower()
    ext = "." + name_lower.split(".")[-1] if "." in name_lower else ""
    score = 0
    patterns = []

    if ext in HIGH_RISK_EXTS:
        score += 70
        patterns.append(f"high-risk extension: {ext}")
    elif ext in MEDIUM_RISK_EXTS:
        score += 35
        patterns.append(f"medium-risk extension: {ext}")

    if re.search(r'(free|crack|keygen|patch|hack|warez)', name_lower):
        score += 25
        patterns.append("suspicious filename")

    score = min(score, 100)
    verdict = "Malicious" if score >= 60 else ("Suspicious" if score >= 30 else "Safe")
    return {"result": verdict, "riskScore": score, "patterns": patterns}

def classify_url(url: str) -> dict:
    url_lower = url.lower()
    score = 0
    patterns = []

    phishing_signs = ["login", "verify", "secure", "update", "bank", "account",
                      "confirm", "suspended", "paypal", "amazon", "microsoft",
                      "apple", "signin"]
    for sign in phishing_signs:
        if sign in url_lower:
            score += 8
            patterns.append(sign)

    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        score += 30
        patterns.append("IP address as host")

    dot_count = url_lower.count(".")
    if dot_count > 4:
        score += 20
        patterns.append("excessive subdomains")

    if "@" in url:
        score += 30
        patterns.append("@ in URL")

    score = min(score, 100)
    verdict = "Fraud Detected" if score >= 60 else ("Suspicious" if score >= 30 else "Safe")
    return {"result": verdict, "riskScore": score, "patterns": list(set(patterns))}

# ─── ROUTES ────────────────────────────────────

@app.get("/")
def root():
    return {"status": "CyberShield AI Backend Online", "version": "2.0"}

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/dashboard")
def dashboard():
    return {**stats, "blockedSources": len(blocked_sources), "totalCases": len(cases)}

# ─── FILE UPLOAD ───────────────────────────────
@app.post("/upload-file")
async def upload_file(file: UploadFile = File(...)):
    path = os.path.join(SANDBOX, file.filename)
    content = await file.read()

    with open(path, "wb") as f:
        f.write(content)

    scan = classify_file(file.filename)
    ts = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    cases[file.filename] = {
        "time": ts,
        "status": scan["result"],
        "riskScore": scan["riskScore"],
        "patterns": scan["patterns"]
    }

    if scan["result"] != "Safe":
        stats["active"] += 1
        stats["fraud"] += 1
    stats["total"] += 1

    return {
        "filename": file.filename,
        "time": ts,
        "result": scan["result"],
        "riskScore": scan["riskScore"],
        "patterns": scan["patterns"]
    }

@app.post("/scan-file")
def scan_file(data: FileScanRequest):
    result = classify_file(data.filename)
    if data.filename in cases:
        cases[data.filename]["status"] = result["result"]
    return result

# ─── TERMINATE ─────────────────────────────────
@app.post("/terminate")
def terminate(data: TerminateRequest):
    path = os.path.join(SANDBOX, data.filename)
    if os.path.exists(path):
        os.remove(path)

    if data.filename in cases:
        cases[data.filename]["status"] = "Terminated"

    if data.source and data.source not in blocked_sources:
        blocked_sources.append(data.source)

    stats["active"] = max(0, stats["active"] - 1)
    stats["terminated"] += 1

    return {"status": "Terminated", "message": "Threat neutralized. Source blocked."}

# ─── FRAUD DETECTION ───────────────────────────
@app.post("/check-phone")
def check_phone(data: PhoneRequest):
    result = classify_phone(data.number)
    stats["total"] += 1
    if result["result"] != "Safe":
        stats["active"] += 1
        stats["fraud"] += 1
    return result

@app.post("/check-sms")
def check_sms(data: SmsRequest):
    result = classify_sms(data.text)
    sms_reports.append({"text": data.text[:100], "result": result, "time": datetime.now().isoformat()})
    stats["total"] += 1
    if result["result"] != "Safe":
        stats["active"] += 1
        stats["fraud"] += 1
    return result

@app.post("/check-email")
def check_email(data: EmailRequest):
    text = data.text.lower()
    score = 0
    patterns = []
    for kw in PHISHING_KEYWORDS:
        if kw in text:
            score += 10
            patterns.append(kw)
    if "click link" in text or "click here" in text:
        score += 25
        patterns.append("click link CTA")
    score = min(score, 100)
    result = "Fraud Detected" if score >= 50 else "Safe"
    return {"result": result, "riskScore": score, "patterns": patterns}

@app.post("/check-url")
def check_url(data: UrlRequest):
    result = classify_url(data.url)
    stats["total"] += 1
    if result["result"] != "Safe":
        stats["active"] += 1
        stats["fraud"] += 1
    return result

# ─── BLOCKED SOURCES ───────────────────────────
@app.get("/blocked-sources")
def get_blocked():
    return {"sources": blocked_sources, "count": len(blocked_sources)}

@app.post("/block-source")
def block_source(data: dict):
    src = data.get("source", "")
    if src and src not in blocked_sources:
        blocked_sources.append(src)
    return {"blocked": blocked_sources}

# ─── CASES ─────────────────────────────────────
@app.get("/cases")
def get_cases():
    return {"cases": cases, "total": len(cases)}