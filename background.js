// background.js — CyberShield v4.0 Content Script
// Intercepts downloads → scans → blocks threats → auto WhatsApp alert

const CYBERSHIELD_API = "http://localhost:3000";

const HIGH_RISK_EXTS = /\.(exe|bat|vbs|ps1|apk|msi|scr|com|pif)$/i;
const MED_RISK_EXTS  = /\.(js|jar|dmg|iso|zip|rar|7z|docm|xlsm)$/i;
const ALL_FILE_EXTS  = /\.(exe|bat|vbs|ps1|apk|msi|scr|com|pif|js|jar|dmg|iso|zip|rar|7z|docm|xlsm|pdf|doc|docx|xls|xlsx|sh|py|rb|php)$/i;

/* ── Get saved WhatsApp number ── */
function getSavedWaNumber() {
  return new Promise((resolve) => {
    chrome.storage.local.get(["waFull", "loggedIn"], (data) => {
      resolve(data.loggedIn && data.waFull ? data.waFull : null);
    });
  });
}

/* ── Build WhatsApp alert message ── */
function buildWaMessage(fileName, verdict, riskScore, patterns, sourceUrl) {
  const emoji  = verdict === "MALICIOUS" ? "🚨🚨🚨" : "⚠️⚠️";
  const time   = new Date().toLocaleString("en-IN", { timeZone: "Asia/Kolkata" });
  let domain   = sourceUrl;
  try { domain = new URL(sourceUrl).hostname; } catch {}

  return [
    `${emoji} *CYBERSHIELD ALERT* ${emoji}`,
    ``,
    `*Status:* FILE BLOCKED`,
    `*Verdict:* ${verdict}`,
    `*Risk Score:* ${riskScore}/100`,
    `*File:* ${fileName}`,
    `*Source:* ${domain}`,
    `*Threat Flags:* ${(patterns || []).slice(0,4).join(", ") || "N/A"}`,
    `*Time:* ${time}`,
    ``,
    `_This file was automatically BLOCKED by CyberShield._`,
    `_Do NOT download or open this file from this source._`
  ].join("\n");
}

/* ── Send WhatsApp alert using saved number ── */
async function sendWhatsAppAlert(fileName, verdict, riskScore, patterns, sourceUrl) {
  const waFull = await getSavedWaNumber();
  if (!waFull) {
    console.warn("[CyberShield] No WhatsApp number saved — skipping alert.");
    return;
  }
  const msg = buildWaMessage(fileName, verdict, riskScore, patterns, sourceUrl);
  const url = `https://wa.me/${waFull}?text=${encodeURIComponent(msg)}`;
  window.open(url, "_blank", "width=520,height=700,noopener");
}

/* ── Local file classifier ── */
function localScan(fileName, fileSize) {
  const nameLow = fileName.toLowerCase();
  let score = 0;
  const patterns = [];

  if (HIGH_RISK_EXTS.test(nameLow)) {
    const ext = nameLow.match(HIGH_RISK_EXTS)?.[0] || "";
    score += 75; patterns.push("High-risk executable: " + ext);
  } else if (MED_RISK_EXTS.test(nameLow)) {
    const ext = nameLow.match(MED_RISK_EXTS)?.[0] || "";
    score += 40; patterns.push("Medium-risk file: " + ext);
  }
  if (fileSize > 50 * 1024 * 1024) { score += 15; patterns.push("Large file (>50MB)"); }
  if (/crack|keygen|hack|patch|warez/i.test(nameLow)) { score += 30; patterns.push("Suspicious filename"); }

  score = Math.min(score, 100);
  const verdict = score >= 60 ? "MALICIOUS" : score >= 30 ? "SUSPICIOUS" : "SAFE";
  return { verdict, riskScore: score, patterns };
}

/* ── Backend scan ── */
async function scanWithBackend(fileName, fileSize, fileType) {
  try {
    const r = await fetch(`${CYBERSHIELD_API}/analyze/file`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fileName, fileSize, fileType }),
      signal: AbortSignal.timeout(4000)
    });
    if (r.ok) return await r.json();
  } catch {}
  return localScan(fileName, fileSize);
}

/* ── Extract filename from URL ── */
function extractFileName(url, contentType) {
  try {
    const path = new URL(url).pathname;
    const name = decodeURIComponent(path.split("/").pop());
    if (name && name.includes(".")) return name;
  } catch {}
  const map = {
    "application/pdf": "file.pdf",
    "application/zip": "archive.zip",
    "application/x-msdownload": "setup.exe",
    "application/vnd.android.package-archive": "app.apk"
  };
  return map[contentType?.split(";")[0].trim()] || "download";
}

/* ── Fetch file to memory ── */
async function fetchToMemory(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const buffer = await r.arrayBuffer();
  return { buffer, sizeBytes: buffer.byteLength, type: r.headers.get("content-type") || "" };
}

/* ── Trigger real download after user allows ── */
function triggerDownload(buffer, fileName, mimeType) {
  const blob = new Blob([buffer], { type: mimeType || "application/octet-stream" });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement("a");
  a.href = url; a.download = fileName; a.style.display = "none";
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 2000);
}

/* ── In-page banner ── */
function showBanner(fileName, verdict, riskScore, patterns, sourceUrl, onAllow, onBlock) {
  document.getElementById("__cs_banner__")?.remove();

  const color = verdict === "MALICIOUS" ? "#ff3d5a" : verdict === "SUSPICIOUS" ? "#ffc442" : "#10ffa0";
  const icon  = verdict === "MALICIOUS" ? "🚨" : verdict === "SUSPICIOUS" ? "⚠️" : "✅";

  const b = document.createElement("div");
  b.id = "__cs_banner__";
  b.style.cssText = `all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;font-family:'Segoe UI',sans-serif;background:#060a14;border-bottom:2px solid ${color};box-shadow:0 4px 30px ${color}33;`;

  b.innerHTML = `
    <style>
      @keyframes __cs_in__ { from{transform:translateY(-100%);opacity:0} to{transform:translateY(0);opacity:1} }
      #__cs_inner__ { display:flex;align-items:center;gap:12px;padding:10px 16px;flex-wrap:wrap;animation:__cs_in__ 0.3s ease; }
      #__cs_ico__   { font-size:22px;flex-shrink:0; }
      #__cs_info__  { flex-grow:1;min-width:140px; }
      #__cs_title__ { color:${color};font-size:12px;font-weight:700;letter-spacing:1px;margin-bottom:2px; }
      #__cs_sub__   { color:#c8d8e8;font-size:11px; }
      #__cs_score__ { color:${color};font-size:20px;font-weight:700;text-align:center;min-width:36px; }
      #__cs_slbl__  { color:#4a6380;font-size:9px;letter-spacing:1px;text-align:center; }
      #__cs_btns__  { display:flex;gap:6px;flex-wrap:wrap; }
      .csb { border:none;padding:6px 12px;border-radius:4px;font-size:11px;font-weight:700;cursor:pointer;transition:opacity 0.2s; }
      .csb:hover { opacity:0.85; }
      #__cs_wa__    { background:#25D366;color:#fff; }
      #__cs_allow__ { background:#10ffa0;color:#000; }
      #__cs_block__ { background:#ff3d5a;color:#fff; }
      #__cs_close__ { background:transparent;border:1px solid #1c2d45;color:#4a6380; }
      #__cs_bar__   { height:3px;width:${riskScore}%;background:${color};box-shadow:0 0 6px ${color};transition:width 0.8s; }
      #__cs_barbg__ { height:3px;background:#0b1120; }
    </style>
    <div id="__cs_inner__">
      <div id="__cs_ico__">${icon}</div>
      <div id="__cs_info__">
        <div id="__cs_title__">CYBERSHIELD — ${verdict}</div>
        <div id="__cs_sub__"><b>${fileName}</b>${patterns.length ? " · " + patterns.slice(0,2).join(", ") : ""}</div>
      </div>
      <div>
        <div id="__cs_score__">${riskScore}</div>
        <div id="__cs_slbl__">RISK/100</div>
      </div>
      <div id="__cs_btns__">
        ${verdict !== "SAFE" ? `<button class="csb" id="__cs_wa__">📲 WhatsApp</button>` : ""}
        <button class="csb" id="__cs_allow__">${verdict === "SAFE" ? "✓ Download" : "✓ Allow"}</button>
        ${verdict !== "SAFE" ? `<button class="csb" id="__cs_block__">✗ Block</button>` : ""}
        <button class="csb" id="__cs_close__">✕</button>
      </div>
    </div>
    <div id="__cs_barbg__"><div id="__cs_bar__"></div></div>
  `;

  document.body.appendChild(b);

  // WhatsApp button → open WA with alert
  b.querySelector("#__cs_wa__")?.addEventListener("click", () => {
    sendWhatsAppAlert(fileName, verdict, riskScore, patterns, sourceUrl);
  });

  // Allow → download
  b.querySelector("#__cs_allow__").addEventListener("click", () => {
    b.remove();
    if (onAllow) onAllow();
  });

  // Block → discard + WA alert
  b.querySelector("#__cs_block__")?.addEventListener("click", () => {
    b.remove();
    if (onBlock) onBlock();
    sendWhatsAppAlert(fileName, verdict, riskScore, patterns, sourceUrl);
  });

  b.querySelector("#__cs_close__").addEventListener("click", () => b.remove());

  // Auto-dismiss safe banner after 4s
  if (verdict === "SAFE") setTimeout(() => b?.remove(), 4000);
}

/* ── Main click interceptor ── */
async function handleClick(event) {
  const link = event.target.closest("a[href]");
  if (!link) return;

  const href = link.getAttribute("href");
  if (!href || href.startsWith("#") || href.startsWith("javascript:") || href.startsWith("mailto:")) return;

  let fullUrl;
  try { fullUrl = new URL(href, window.location.href).href; }
  catch { return; }

  if (!ALL_FILE_EXTS.test(fullUrl) && !link.hasAttribute("download")) return;

  event.preventDefault();
  event.stopPropagation();

  // Scanning notice
  const notice = document.createElement("div");
  notice.id = "__cs_notice__";
  notice.style.cssText = `all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#060a14;border-bottom:2px solid #00f7ff;font-family:'Segoe UI',sans-serif;color:#00f7ff;padding:10px 20px;font-size:12px;font-weight:600;letter-spacing:1px;`;
  notice.textContent = "⟳  CYBERSHIELD: Fetching file to secure memory for scanning...";
  document.body.appendChild(notice);

  let buffer = null, fileType = "", fileName = extractFileName(fullUrl, ""), fileSize = 0;

  try {
    const f = await fetchToMemory(fullUrl);
    buffer   = f.buffer;
    fileType = f.type;
    fileSize = f.sizeBytes;
    if (!fileName || !fileName.includes(".")) fileName = extractFileName(fullUrl, fileType);
  } catch {
    notice.remove();
    showBanner(
      fileName || "unknown", "SUSPICIOUS", 50,
      ["Could not pre-scan — CORS restriction or direct link"],
      fullUrl,
      () => window.open(fullUrl, "_blank"),
      () => {}
    );
    return;
  }

  notice.remove();

  const result    = await scanWithBackend(fileName, fileSize, fileType);
  const verdict   = result.verdict   || "SUSPICIOUS";
  const riskScore = result.riskScore || 50;
  const patterns  = result.patterns  || [];

  showBanner(
    fileName, verdict, riskScore, patterns, fullUrl,
    () => triggerDownload(buffer, fileName, fileType),
    () => { buffer = null; }
  );

  // Auto-download if SAFE
  if (verdict === "SAFE") {
    setTimeout(() => triggerDownload(buffer, fileName, fileType), 1800);
  }

  // Auto WhatsApp alert if MALICIOUS (uses saved number)
  if (verdict === "MALICIOUS") {
    setTimeout(() => sendWhatsAppAlert(fileName, verdict, riskScore, patterns, fullUrl), 600);
  }
}

document.addEventListener("click", handleClick, true);
console.log("[CyberShield] v4.0 active on", window.location.hostname);