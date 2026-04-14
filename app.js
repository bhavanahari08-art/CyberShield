// app.js — CyberShield v4.0
// Login with WhatsApp → Full dashboard → WA alerts on threats

const API_URL  = "http://127.0.0.1:8000";
const NODE_URL = "http://localhost:3000";

/* ── STATE ── */
let activeCases      = 0;
let neutralizedCount = 0;
let totalDetections  = 0;
let myChartInstance  = null;
let blacklistedSources = [];
let caseList = [];
let caseIdCounter = 1000;

// Current logged-in user
let currentUser = { name: "", waFull: "" };

/* ════════════════════════════════════════
   LOGIN
════════════════════════════════════════ */
function initLogin() {
  // Check localStorage for saved session
  const saved = localStorage.getItem("cs_user");
  if (saved) {
    try {
      currentUser = JSON.parse(saved);
      showDashboard();
      return;
    } catch {}
  }
  document.getElementById("login-page").style.display    = "flex";
  document.getElementById("dashboard-page").style.display = "none";
}

document.getElementById("activateBtn").addEventListener("click", () => {
  const name    = document.getElementById("loginName").value.trim();
  const code    = document.getElementById("countryCode").value.trim().replace(/\D/g, "");
const num = document.getElementById("waNumber").value.trim().replace(/\D/g, "");

if (num.length !== 10) {
  alert("Enter valid 10 digit number");
  return;
}
  const errEl   = document.getElementById("loginError");

  if (!num || num.length < 8) {
    errEl.style.display = "block";
    return;
  }
  errEl.style.display = "none";

  currentUser = { name: name || "User", waFull: (code || "91") + num };
  localStorage.setItem("cs_user", JSON.stringify(currentUser));
  showDashboard();
});

function showDashboard() {
  document.getElementById("login-page").style.display    = "none";
  document.getElementById("dashboard-page").style.display = "block";

  // Fill sidebar user info
  document.getElementById("sidebarName").textContent = currentUser.name || "User";
  const wn = currentUser.waFull;
  let display = "+" + wn;
  if (wn.length >= 10) display = `+${wn.slice(0, wn.length-10)} ${wn.slice(-10)}`;
  document.getElementById("sidebarNum").textContent = display;

  initDashboard();
}

function logout() {
  localStorage.removeItem("cs_user");
  currentUser = { name: "", waFull: "" };
  document.getElementById("login-page").style.display    = "flex";
  document.getElementById("dashboard-page").style.display = "none";
  // Reset form
  document.getElementById("loginName").value = "";
  document.getElementById("waNumber").value  = "";
}

document.getElementById("sideLogoutBtn").addEventListener("click", logout);

/* ════════════════════════════════════════
   WHATSAPP
════════════════════════════════════════ */
function buildWaMessage(type, content, verdict, riskScore, patterns) {
  const emoji = verdict === "MALICIOUS" ? "🚨🚨🚨" : "⚠️⚠️";
  const time  = new Date().toLocaleString("en-IN", { timeZone: "Asia/Kolkata" });
  return [
    `${emoji} *CYBERSHIELD ALERT* ${emoji}`,
    ``,
    `*Verdict:* ${verdict}`,
    `*Type:* ${type}`,
    `*Content:* ${String(content).substring(0, 80)}`,
    `*Risk Score:* ${riskScore}/100`,
    `*Threat Flags:* ${(patterns || []).slice(0,4).join(", ") || "N/A"}`,
    `*User:* ${currentUser.name}`,
    `*Time:* ${time}`,
    ``,
    `_Threat detected and blocked by CyberShield._`
  ].join("\n");
}

function sendWhatsAppAlert(type, content, verdict, riskScore, patterns) {
  const saved = JSON.parse(localStorage.getItem("cs_user") || "{}");

  if (!saved.waFull) {
    console.error("No WhatsApp number found!");
    return;
  }

  const msg = `
🚨 CYBERSHIELD ALERT 🚨
Type: ${type}
Content: ${content}
Verdict: ${verdict}
Risk: ${riskScore}/100
Flags: ${(patterns || []).join(", ")}
  `;

  // 🔥 CALL BACKEND (AUTO SEND)
  fetch("http://localhost:3000/send-wa", {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      to: saved.waFull,
      message: msg
    })
  })
  .then(res => res.json())
  .then(data => console.log("WA Sent:", data))
  .catch(err => console.error("Error:", err));
}

function openWhatsAppFromDashboard() {
  if (!currentUser.waFull) {
    showToast("Please login with your WhatsApp number first.", "error");
    return;
  }
  window.open(`https://wa.me/${currentUser.waFull}`, "_blank");
}

document.getElementById("sideWaBtn").addEventListener("click", openWhatsAppFromDashboard);

/* ════════════════════════════════════════
   NAVIGATION
════════════════════════════════════════ */
function switchTab(event, tabId) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));
  document.getElementById(tabId).classList.add('active');
  event.currentTarget.classList.add('active');
  logAI(`Navigating to: ${tabId.replace('tab-','').toUpperCase()}`);
}

/* ════════════════════════════════════════
   TOAST
════════════════════════════════════════ */
function showToast(message, type = 'info') {
  const t = document.getElementById('toast');
  t.textContent = message;
  t.className = `toast ${type === 'error' ? 'error' : type === 'success' ? 'success' : ''}`;
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 4000);
}

/* ════════════════════════════════════════
   LOG
════════════════════════════════════════ */
function logAI(message, type = "info") {
  const logList = document.getElementById("notifications");
  if (!logList) return;
  const time = new Date().toLocaleTimeString([], { hour12: false });
  const li   = document.createElement("li");
  const colors = { fraud:"#ff3d5a", safe:"#10ffa0", warn:"#ffc442", info:"#00f7ff" };
  const color  = colors[type] || colors.info;
  li.style.cssText = `color:${color};font-family:'Share Tech Mono',monospace;font-size:12px;margin-bottom:6px;padding:6px 10px;border-left:2px solid ${color};background:${color}11;border-radius:0 4px 4px 0;`;
  logList.prepend(li);
  let i = 0;
  const txt = `[${time}] ${message}`;
  const t = setInterval(() => { li.textContent += txt.charAt(i); i++; if(i>=txt.length) clearInterval(t); }, 8);
}

function clearLogs() {
  document.getElementById("notifications").innerHTML = '';
  logAI("Logs cleared.");
}

/* ════════════════════════════════════════
   CHART
════════════════════════════════════════ */
function initChart() {
  const canvas = document.getElementById('networkChart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const g   = ctx.createLinearGradient(0, 0, 0, 260);
  g.addColorStop(0, 'rgba(0,247,255,0.25)');
  g.addColorStop(1, 'rgba(0,247,255,0)');
  myChartInstance = new Chart(ctx, {
    type: 'line',
    data: {
      labels: Array(20).fill(''),
      datasets: [{ data: Array.from({length:20},()=>Math.floor(Math.random()*20+20)), borderColor:'#00f7ff', backgroundColor:g, fill:true, tension:0.4, borderWidth:2, pointRadius:0 }]
    },
    options: {
      responsive: true, maintainAspectRatio: false, animation: { duration: 300 },
      plugins: { legend: { display: false } },
      scales: {
        y: { min:0, max:100, grid:{color:'rgba(255,255,255,0.04)'}, ticks:{color:'#4a6380',font:{family:'Share Tech Mono',size:10}} },
        x: { grid:{display:false}, ticks:{display:false} }
      }
    }
  });
  setInterval(() => {
    const load = Math.floor(Math.random()*30+15);
    const el = document.getElementById('sysLoad'); const bar = document.getElementById('sysLoadBar');
    if(el) el.textContent = load+'%'; if(bar) bar.style.width = load+'%';
    updateGraph(Math.floor(Math.random()*20+20));
  }, 3000);
}

function updateGraph(v) { if(!myChartInstance) return; myChartInstance.data.datasets[0].data.shift(); myChartInstance.data.datasets[0].data.push(v); myChartInstance.update('none'); }
function triggerSpike() { updateGraph(95); setTimeout(()=>updateGraph(72),800); setTimeout(()=>updateGraph(40),1600); }

/* ════════════════════════════════════════
   BACKEND CHECK
════════════════════════════════════════ */
async function checkBackendStatus() {
  logAI("Pinging backend...");
  const aiStatus = document.getElementById('aiEngineStatus');
  try {
    const r = await fetch(`${API_URL}/dashboard`, { signal: AbortSignal.timeout(2000) });
    if (r.ok) { if(aiStatus) aiStatus.textContent="Optimal"; logAI("Backend online (Python:8000)","safe"); showToast("Backend connected ✓","success"); return true; }
  } catch {}
  try {
    const r = await fetch(`${NODE_URL}/health`, { signal: AbortSignal.timeout(2000) });
    if (r.ok) { if(aiStatus) aiStatus.textContent="Optimal"; logAI("Backend online (Node:3000)","safe"); return true; }
  } catch {}
  if(aiStatus) aiStatus.textContent="Offline (local)";
  logAI("Backend offline — using local AI analysis","warn");
  return false;
}

/* ════════════════════════════════════════
   LOCAL CLASSIFIER
════════════════════════════════════════ */
const PHISHING_KW  = ["win","prize","bank","urgent","login","verify","password","gift","click here","claim","otp","suspended","account","free","congratulations","lucky","selected","act now","limited time","confirm your","bit.ly","tinyurl","transfer","bitcoin","wallet","lottery","reward","kyc"];
const HIGH_RISK_EX = [".exe",".bat",".vbs",".ps1",".apk",".msi",".scr",".com",".pif"];
const MED_RISK_EX  = [".js",".jar",".dmg",".iso",".zip",".rar",".7z",".docm",".xlsm"];

function localClassify(type, data) {
  let score = 0, patterns = [], reason = "";
  if (type === "sms" || type === "email") {
    const text = (data.text||"").toLowerCase();
    PHISHING_KW.forEach(kw => { if(text.includes(kw)){ score+=12; patterns.push(kw); } });
    if(/https?:\/\/[^\s]+/.test(text)){ score+=10; patterns.push("contains URL"); }
    if(/bit\.ly|tinyurl|t\.co/i.test(text)){ score+=20; patterns.push("shortened URL"); }
    if(/otp/i.test(text)||/\b\d{4,6}\b/.test(text)){ score+=15; patterns.push("OTP extraction"); }
    reason = patterns.length>0 ? `Phishing patterns: ${patterns.slice(0,4).join(", ")}.` : "No suspicious patterns.";
  } else if (type==="phone") {
    const num=data.number||"";
    if(num.includes("000")){ score+=40; patterns.push("repeated zeros"); }
    if(num.startsWith("+0")){ score+=30; patterns.push("invalid code"); }
    if(num.replace(/\D/g,'').length<7){ score+=50; patterns.push("too short"); }
    reason = score>0 ? `Phone scam indicators: ${patterns.join(", ")}.` : "Number appears legitimate.";
  } else if (type==="file") {
    const name=(data.fileName||"").toLowerCase();
    const ext=name.includes(".")?"."+name.split(".").pop():"";
    if(HIGH_RISK_EX.includes(ext)){ score+=70; patterns.push("high-risk: "+ext); }
    else if(MED_RISK_EX.includes(ext)){ score+=35; patterns.push("medium-risk: "+ext); }
    if(data.fileSize>50000){ score+=15; patterns.push("large file"); }
    if(/free|crack|keygen|patch|hack/i.test(name)){ score+=25; patterns.push("suspicious name"); }
    reason = patterns.length>0 ? `File risk: ${patterns.join(", ")}.` : "File metadata clean.";
  } else if (type==="url") {
    const url=(data.url||"").toLowerCase();
    ["login","verify","secure","update","bank","account","confirm","suspended","paypal","amazon","microsoft","apple","signin"].forEach(s=>{if(url.includes(s)){score+=8;patterns.push(s);}});
    if(/@/.test(url)){ score+=30; patterns.push("@ in URL"); }
    if(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)){ score+=30; patterns.push("IP as host"); }
    if((url.match(/\./g)||[]).length>4){ score+=20; patterns.push("excessive subdomains"); }
    reason = patterns.length>0 ? `Phishing URL: ${[...new Set(patterns)].slice(0,4).join(", ")}.` : "URL appears safe.";
  }
  score = Math.min(score, 100);
  const verdict = score>=60?"MALICIOUS":score>=30?"SUSPICIOUS":"SAFE";
  return { verdict, riskScore:score, fraudProbability:score+"%", reason, patterns:[...new Set(patterns)], recommendation:score>=30?"BLOCK":"ALLOW" };
}

/* ════════════════════════════════════════
   BACKEND ANALYSIS
════════════════════════════════════════ */
async function analyzeWithBackend(type, payload) {
  const map = { sms:"/check-sms", phone:"/check-phone", email:"/check-email", file:"/scan-file" };
  if (map[type]) {
    try {
      const r = await fetch(`${API_URL}${map[type]}`, { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload), signal:AbortSignal.timeout(3000) });
      if(r.ok){ const d=await r.json(); const f=d.result&&d.result!=="Safe"; return { verdict:f?"MALICIOUS":"SAFE", riskScore:d.riskScore||15, reason:d.result||"Analysis complete.", patterns:d.patterns||[], recommendation:f?"BLOCK":"ALLOW" }; }
    } catch {}
  }
  try {
    const r = await fetch(`${NODE_URL}/analyze/${type}`, { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload), signal:AbortSignal.timeout(3000) });
    if(r.ok) return await r.json();
  } catch {}
  return localClassify(type, payload);
}

/* ════════════════════════════════════════
   RENDER RESULT
════════════════════════════════════════ */
function renderResult(containerId, result, title) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const cls  = result.verdict==="MALICIOUS"?"result-fraud":result.verdict==="SUSPICIOUS"?"result-warn":"result-safe";
  const icon = result.verdict==="MALICIOUS"?"🚨":result.verdict==="SUSPICIOUS"?"⚠️":"✅";
  const scoreColor = result.riskScore>=60?"#ff3d5a":result.riskScore>=30?"#ffc442":"#10ffa0";
  const tags = (result.patterns||[]).length>0 ? `<div style="margin-top:8px">${result.patterns.slice(0,5).map(p=>`<span style="display:inline-block;margin:2px;padding:2px 8px;background:rgba(255,255,255,0.07);border-radius:3px;font-size:10px;font-family:monospace">${p}</span>`).join('')}</div>` : '';
  el.innerHTML = `
    <div class="${cls}">
      <div class="result-title">${icon} ${title}: ${result.verdict}</div>
      <div class="result-body">${result.reason||''}</div>
      ${result.fraudProbability?`<div style="font-size:12px;margin-top:6px;opacity:0.8">Fraud Probability: <strong>${result.fraudProbability}</strong></div>`:''}
      ${tags}
      <div class="risk-bar-wrap">
        <div class="risk-bar-label"><span>RISK SCORE</span><span>${result.riskScore}/100</span></div>
        <div class="risk-bar"><div class="risk-bar-fill" style="width:0%;background:${scoreColor}" data-target="${result.riskScore}%"></div></div>
      </div>
      ${result.recommendation?`<div style="margin-top:10px;font-size:11px;font-family:monospace">RECOMMENDATION: <strong style="color:${result.recommendation==='BLOCK'?'#ff3d5a':'#10ffa0'}">${result.recommendation}</strong></div>`:''}
    </div>`;
  setTimeout(()=>{ const b=el.querySelector('.risk-bar-fill'); if(b) b.style.width=b.dataset.target; },100);
}

/* ════════════════════════════════════════
   CASE MANAGER
════════════════════════════════════════ */
function addCase(type, content, result) {
  const id  = `CS-${++caseIdCounter}`;
  const now = new Date().toLocaleTimeString([],{hour12:false});
  caseList.unshift({ id, type, content, result, status:result.verdict, time:now });
  renderCaseTable();
  return id;
}

function renderCaseTable() {
  const tbody = document.getElementById('caseTableBody');
  if (!tbody) return;
  if (caseList.length===0) { tbody.innerHTML='<tr class="empty-row"><td colspan="7">No cases yet. Run a scan to populate.</td></tr>'; return; }
  tbody.innerHTML = caseList.map(c => {
    const bcls = c.status==="MALICIOUS"?"badge-malicious":c.status==="SUSPICIOUS"?"badge-suspicious":c.status==="TERMINATED"?"badge-terminated":c.status==="ALLOWED"?"badge-safe":"badge-pending";
    const scls = c.result.riskScore>=60?"risk-high":c.result.riskScore>=30?"risk-mid":"risk-low";
    const done = c.status==="TERMINATED"||c.status==="ALLOWED";
    return `<tr>
      <td class="case-id">${c.id}</td>
      <td><span class="badge badge-pending">${c.type}</span></td>
      <td class="case-content" title="${c.content}">${c.content}</td>
      <td class="risk-score ${scls}">${c.result.riskScore}</td>
      <td><span class="badge ${bcls}">${c.status}</span></td>
      <td style="font-family:monospace;font-size:11px;color:#4a6380">${c.time}</td>
      <td class="case-actions">${done?'<span style="font-size:11px;color:#4a6380">—</span>':`<button class="btn-terminate" onclick="terminateCase('${c.id}')">Terminate</button><button class="btn-allow" onclick="allowCase('${c.id}')">Allow</button>`}</td>
    </tr>`;
  }).join('');
}

function terminateCase(id) {
  const c = caseList.find(x=>x.id===id); if(!c) return;
  c.status = "TERMINATED";
  if (c.content && !blacklistedSources.includes(c.content)) {
    blacklistedSources.push(c.content);
    const bl = document.getElementById('blacklistCount'); if(bl) bl.textContent=blacklistedSources.length;
    logAI(`Source blocked: ${c.content.substring(0,40)}`,"fraud");
  }
  activeCases=Math.max(0,activeCases-1); neutralizedCount++;
  document.getElementById('activeCount').textContent=activeCases;
  document.getElementById('neutralizedCount').textContent=neutralizedCount;
  renderCaseTable();

  // Send WhatsApp alert on termination
  sendWhatsAppAlert(c.type, c.content, c.status, c.result.riskScore, c.result.patterns||[]);
  showToast("⚡ Threat Neutralized. Source blocked. WA alert sent.","success");
  logAI(`TERMINATED: Case ${id}`,"safe");
}

function allowCase(id) {
  const c = caseList.find(x=>x.id===id); if(!c) return;
  c.status = "ALLOWED";
  activeCases=Math.max(0,activeCases-1);
  document.getElementById('activeCount').textContent=activeCases;
  renderCaseTable();
  showToast(`Case ${id} — download allowed.`,"info");
  logAI(`ALLOWED: Case ${id}`,"safe");
}

function clearAllCases() { caseList=[]; renderCaseTable(); }

/* ════════════════════════════════════════
   SCAN ACTIONS
════════════════════════════════════════ */
async function performScan(type, data, displayContent, resultContainerId) {
  totalDetections++;
  document.getElementById('totalCount').textContent=totalDetections;
  logAI(`INTAKE: Analyzing ${type}...`);
  for (const s of ["Preprocessing...","Pattern matching...","AI scoring..."]) {
    await new Promise(r=>setTimeout(r,400)); logAI(s);
  }
  const result = await analyzeWithBackend(type, data);
  if (result.verdict!=="SAFE") {
    activeCases++; document.getElementById('activeCount').textContent=activeCases;
    logAI(`[!] ALERT: ${result.verdict} — ${type.toUpperCase()}`,"fraud");
    triggerSpike();
    // Auto WhatsApp alert on threat
    sendWhatsAppAlert(type.toUpperCase(), displayContent, result.verdict, result.riskScore, result.patterns||[]);
  } else {
    logAI(`[✓] CLEAN: ${type.toUpperCase()} verified SAFE.`,"safe");
    updateGraph(Math.floor(Math.random()*20+30));
  }
  const caseId = addCase(type.toUpperCase(), displayContent, result);
  logAI(`Case created: ${caseId}`,"info");
  if (resultContainerId) renderResult(resultContainerId, result, type.toUpperCase()+" ANALYSIS");
  return result;
}

async function checkPhone() {
  const phone = document.getElementById("phone").value.trim();
  if (!phone) { showToast("Enter a phone number.","error"); return; }
  await performScan("phone",{number:phone},phone,"phoneResult");
}

async function checkMessage() {
  const msg = document.getElementById("message").value.trim();
  if (!msg) { showToast("Enter message content.","error"); return; }
  await performScan("sms",{text:msg},msg.substring(0,50)+"...","smsResult");
}

async function checkURL() {
  const url = document.getElementById("urlInput").value.trim();
  if (!url) { showToast("Enter a URL.","error"); return; }
  await performScan("url",{url},url.substring(0,60),"urlResult");
}

function previewFile() {
  const fi=document.getElementById("fileInput"), prev=document.getElementById("filePreview"), btn=document.getElementById("scanBtn");
  if(!fi.files[0]) return;
  const f=fi.files[0];
  prev.classList.remove('hidden');
  prev.innerHTML=`▣ ${f.name} &nbsp;|&nbsp; ${(f.size/1024).toFixed(1)} KB &nbsp;|&nbsp; ${f.type||'unknown'}`;
  btn.disabled=false;
  document.getElementById('fileResult').innerHTML='';
}

async function uploadFile() {
  const file=document.getElementById("fileInput").files[0];
  if(!file){ showToast("Select a file first.","error"); return; }
  const fd={fileName:file.name,fileSize:Math.round(file.size/1024),fileType:file.type};
  logAI(`INTAKE: Uploading ${file.name} to sandbox...`);
  try {
    const form=new FormData(); form.append("file",file);
    const r=await fetch(`${API_URL}/upload-file`,{method:"POST",body:form,signal:AbortSignal.timeout(5000)});
    if(r.ok){ const d=await r.json(); logAI(`SANDBOX: ${d.filename} received`,"info"); }
  } catch { logAI("Backend unavailable — local analysis","warn"); }
  await performScan("file",fd,file.name,"fileResult");
}

async function simulateScanLink() {
  const link=document.getElementById("scanLinkInput").value.trim();
  if(!link){ showToast("Enter a scan link.","error"); return; }
  const re=document.getElementById("scanLinkResult");
  re.innerHTML=`<div class="result-info"><div class="result-title">⟳ SCAN INITIATED</div><div class="result-body">Processing: <code>${link}</code><br>Fetching metadata...</div></div>`;
  logAI(`WhatsApp scan link received: ${link}`);
  await new Promise(r=>setTimeout(r,1200));
  const parts=link.split('/'); const fileId=parts[parts.length-1]||"unknown";
  const urlResult=await analyzeWithBackend("url",{url:link});
  const fileResult=await analyzeWithBackend("file",{fileName:`${fileId}.pdf`,fileSize:500,fileType:"application/pdf"});
  const combined=Math.round((urlResult.riskScore+fileResult.riskScore)/2);
  const verdict=combined>=60?"MALICIOUS":combined>=30?"SUSPICIOUS":"SAFE";
  const result={verdict,riskScore:combined,reason:`URL: ${urlResult.reason} File: ${fileResult.reason}`,patterns:[...(urlResult.patterns||[]),...(fileResult.patterns||[])],recommendation:combined>=30?"BLOCK":"ALLOW"};
  renderResult("scanLinkResult",result,"WHATSAPP SCAN LINK");
  addCase("SCANLINK",link.substring(0,60),result);
  totalDetections++; document.getElementById('totalCount').textContent=totalDetections;
  if(verdict!=="SAFE"){ activeCases++; document.getElementById('activeCount').textContent=activeCases; triggerSpike(); sendWhatsAppAlert("SCANLINK",link,verdict,combined,result.patterns); }
}

async function triggerGlobalScan() {
  logAI("GLOBAL SCAN: Initiating full threat sweep..."); showToast("Global scan initiated...");
  const samples=[
    {type:"sms",data:{text:"Congratulations! You won a prize. Click: bit.ly/abc123"},display:"Prize SMS sample"},
    {type:"phone",data:{number:"+00-000-0000000"},display:"+00-000-0000000"},
    {type:"url",data:{url:"http://secure-bank-verify.login-update.xyz/account"},display:"Suspicious URL sample"},
  ];
  for(const s of samples){ await new Promise(r=>setTimeout(r,800)); await performScan(s.type,s.data,s.display,null); }
  logAI("GLOBAL SCAN: Complete.","safe"); showToast("Global scan complete. Check Case Manager.","success");
  setTimeout(()=>{
    document.querySelectorAll('.tab-panel').forEach(p=>p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(i=>i.classList.remove('active'));
    document.getElementById('tab-cases').classList.add('active');
    document.querySelectorAll('.nav-item')[3].classList.add('active');
  },1000);
}

/* ════════════════════════════════════════
   INIT
════════════════════════════════════════ */
function initDashboard() {
  initChart();
  logAI("CYBERSHIELD AI: Online. All systems nominal.","safe");
  logAI(`Logged in as: ${currentUser.name}`,"info");
  logAI("WhatsApp alerts: ENABLED","safe");
  setTimeout(checkBackendStatus, 1000);
}

window.onload = () => {
  initLogin();
};