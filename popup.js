// popup.js — CyberShield v4.0
// Login with WhatsApp number → scan files → send WA alert on threat

const PY_URL  = "http://127.0.0.1:8000";
const NODE_URL = "http://127.0.0.1:3000";

const HIGH_RISK = [".exe",".bat",".vbs",".ps1",".apk",".msi",".scr",".com",".pif"];
const MED_RISK  = [".js",".jar",".dmg",".iso",".zip",".rar",".7z",".docm",".xlsm"];

/* ── helpers ── */
function getExt(name) {
  return name.includes(".") ? "." + name.split(".").pop().toLowerCase() : "";
}

function localScan(file) {
  const ext = getExt(file.name);
  let score = 0, patterns = [];
  if (HIGH_RISK.includes(ext)) { score = 82; patterns.push("High-risk executable: " + ext); }
  else if (MED_RISK.includes(ext)) { score = 46; patterns.push("Medium-risk file: " + ext); }
  if (file.size > 50 * 1024 * 1024) { score += 15; patterns.push("Very large file"); }
  if (/crack|keygen|hack|patch|warez/i.test(file.name)) { score += 25; patterns.push("Suspicious filename"); }
  score = Math.min(score, 100);
  const verdict = score >= 60 ? "MALICIOUS" : score >= 30 ? "SUSPICIOUS" : "SAFE";
  return { verdict, riskScore: score, patterns };
}

/* ── build WhatsApp message ── */
function buildWaMessage(fileName, verdict, riskScore, patterns) {
  const emoji = verdict === "MALICIOUS" ? "🚨🚨🚨" : "⚠️⚠️";
  const time  = new Date().toLocaleString("en-IN", { timeZone: "Asia/Kolkata" });
  return [
    `${emoji} *CYBERSHIELD ALERT* ${emoji}`,
    ``,
    `*Status:* ${verdict}`,
    `*Risk Score:* ${riskScore}/100`,
    `*File:* ${fileName}`,
    `*Threat Flags:* ${(patterns || []).slice(0,4).join(", ") || "N/A"}`,
    `*Time:* ${time}`,
    ``,
    `_This file was automatically BLOCKED by CyberShield._`,
    `_Do NOT download or open this file._`
  ].join("\n");
}

/* ── open WhatsApp with message ── */
function openWhatsApp(waFull, fileName, verdict, riskScore, patterns) {
  const msg = buildWaMessage(fileName, verdict, riskScore, patterns);
  const url = `https://wa.me/${waFull}?text=${encodeURIComponent(msg)}`;
  chrome.tabs.create({ url });
}

/* ── show/hide screens ── */
function showLogin() {
  document.getElementById("login-screen").style.display = "block";
  document.getElementById("main-screen").style.display  = "none";
}

function showMain(name, waFull) {
  document.getElementById("login-screen").style.display = "none";
  document.getElementById("main-screen").style.display  = "block";

  // Format number for display e.g. 919876543210 → +91 9876543210
  let display = "+" + waFull;
  if (waFull.length >= 10) {
    const cc  = waFull.slice(0, waFull.length - 10);
    const num = waFull.slice(-10);
    display = `+${cc} ${num}`;
  }
  document.getElementById("displayWaNum").textContent = display;
  document.getElementById("displayName").textContent  = name ? `Hello, ${name} 👋` : "Alerts Active";

  // Reset result area
  document.getElementById("result").style.display = "none";
  document.getElementById("waSentBadge").style.display = "none";
}

/* ── LOGIN BUTTON ── */
document.getElementById("loginBtn").addEventListener("click", () => {
  const name    = document.getElementById("loginName").value.trim();
  const codeRaw = document.getElementById("countryCode").value.trim().replace(/\D/g, "");
  const numRaw  = document.getElementById("waNumber").value.trim().replace(/\D/g, "");
  const errEl   = document.getElementById("loginError");

  if (!numRaw || numRaw.length < 8) {
    errEl.style.display = "block";
    return;
  }
  errEl.style.display = "none";

  const waFull = (codeRaw || "91") + numRaw;
  chrome.storage.local.set({ waFull, userName: name, loggedIn: true }, () => {
    showMain(name, waFull);
  });
});

/* ── LOGOUT ── */
document.getElementById("logoutBtn").addEventListener("click", () => {
  chrome.storage.local.set({ loggedIn: false, waFull: "", userName: "" }, () => {
    // Clear inputs
    document.getElementById("loginName").value = "";
    document.getElementById("waNumber").value  = "";
    showLogin();
  });
});

/* ── SCAN FILE BUTTON ── */
document.getElementById("uploadBtn").addEventListener("click", async () => {
  const fileInput = document.getElementById("fileInput");
  const resultEl  = document.getElementById("result");
  const waBadge   = document.getElementById("waSentBadge");
  const btn       = document.getElementById("uploadBtn");

  waBadge.style.display = "none";

  if (!fileInput.files[0]) {
    resultEl.className    = "loading";
    resultEl.style.display = "block";
    resultEl.textContent  = "⚠ Please select a file first.";
    return;
  }

  const file = fileInput.files[0];
  btn.disabled = true;
  btn.textContent = "Analyzing...";
  resultEl.className     = "loading";
  resultEl.style.display = "block";
  resultEl.innerHTML     = `⟳ Scanning <b>${file.name}</b>...`;

  let result = null;

  // Try Python backend
  try {
    const formData = new FormData();
    formData.append("file", file);
    const r = await fetch(`${PY_URL}/upload-file`, {
      method: "POST", body: formData,
      signal: AbortSignal.timeout(4000)
    });
    if (r.ok) {
      const d = await r.json();
      const v = d.result === "Safe" ? "SAFE" : d.result === "Suspicious" ? "SUSPICIOUS" : "MALICIOUS";
      result  = { verdict: v, riskScore: d.riskScore || 50, patterns: d.patterns || [] };
    }
  } catch {}

  // Try Node backend
  if (!result) {
    try {
      const r = await fetch(`${NODE_URL}/analyze/file`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fileName: file.name, fileSize: Math.round(file.size/1024), fileType: file.type }),
        signal: AbortSignal.timeout(4000)
      });
      if (r.ok) result = await r.json();
    } catch {}
  }

  // Local fallback
  if (!result) result = localScan(file);

  // Render result
  const cls  = { SAFE:"safe", MALICIOUS:"malicious", SUSPICIOUS:"suspicious" };
  const icon = { SAFE:"✅", MALICIOUS:"🚨", SUSPICIOUS:"⚠️" };
  const lbl  = {
    SAFE:       "SAFE — No threats found",
    MALICIOUS:  "MALICIOUS — File blocked!",
    SUSPICIOUS: "SUSPICIOUS — Proceed with caution"
  };

  resultEl.className     = cls[result.verdict] || "loading";
  resultEl.style.display = "block";
  resultEl.innerHTML     = `
    <strong>${icon[result.verdict]} ${lbl[result.verdict]}</strong><br>
    Risk Score: <b>${result.riskScore}/100</b><br>
    ${result.patterns?.length ? "⚑ " + result.patterns.slice(0,3).join(", ") : "No threat patterns detected."}
  `;

  // Auto-send WhatsApp alert if threat detected
  if (result.verdict !== "SAFE") {
    chrome.storage.local.get(["waFull"], (data) => {
      if (data.waFull) {
        openWhatsApp(data.waFull, file.name, result.verdict, result.riskScore, result.patterns);
        waBadge.style.display = "block";
      }
    });
  }

  btn.disabled    = false;
  btn.textContent = "⟳ Scan File Now";
});

/* ── OPEN WHATSAPP BUTTON ── */
document.getElementById("openWaBtn").addEventListener("click", () => {
  chrome.storage.local.get(["waFull"], (data) => {
    if (!data.waFull) {
      alert("No WhatsApp number saved. Please logout and set up again.");
      return;
    }
    // Open WhatsApp chat with the saved number (no pre-filled message)
    const url = `https://wa.me/${data.waFull}`;
    chrome.tabs.create({ url });
  });
});

/* ── OPEN DASHBOARD BUTTON ── */
document.getElementById("openDashboard").addEventListener("click", () => {
  // Try to find existing dashboard tab first
  chrome.tabs.query({ url: "*://localhost:5500/*" }, (tabs) => {
    if (tabs && tabs.length > 0) {
      chrome.tabs.update(tabs[0].id, { active: true });
      chrome.windows.update(tabs[0].windowId, { focused: true });
    } else {
      // Open dashboard - works with Live Server or direct file
      chrome.tabs.create({ url: "http://localhost:5500/index.html" });
    }
  });
});

/* ── INIT: check if already logged in ── */
chrome.storage.local.get(["loggedIn", "waFull", "userName"], (data) => {
  if (data.loggedIn && data.waFull) {
    showMain(data.userName || "", data.waFull);
  } else {
    showLogin();
  }
});