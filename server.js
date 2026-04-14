// server.js — CyberShield Node.js/Express Backend
// Run with: node server.js  (or: npm start)

import express from "express";
import cors from "cors";
import { buildPrompt } from "./aiPrompts.js";

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ─── HELPERS ───────────────────────────────────
function random(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function containsKeywords(text = "", keywords = []) {
  const lower = text.toLowerCase();
  return keywords.filter(k => lower.includes(k));
}

const PHISHING_KEYWORDS = [
  "otp", "click", "link", "verify", "urgent", "win", "prize",
  "bank", "password", "account", "suspended", "free", "congratulations",
  "bitcoin", "wallet", "transfer", "reward"
];

const URL_PHISHING_SIGNS = [
  "login", "verify", "secure", "update", "bank", "account",
  "confirm", "suspended", "paypal", "amazon", "microsoft", "apple", "signin"
];

// ─── HEALTH ────────────────────────────────────
app.get("/health", (req, res) => {
  res.json({ status: "ok", server: "CyberShield Node Backend", version: "2.0" });
});

// ─── UNIFIED ANALYZE ENDPOINT ─────────────────
app.post("/analyze/:type", (req, res) => {
  const { type } = req.params;

  let verdict = "SAFE";
  let malicious = false;
  let riskScore = random(5, 20);
  let reason = "No suspicious patterns detected.";
  let patterns = [];
  let recommendation = "ALLOW";

  // ── SMS ──
  if (type === "sms") {
    const text = req.body.text || "";
    const found = containsKeywords(text, PHISHING_KEYWORDS);
    patterns = found;

    if (found.length > 0) {
      malicious = found.length >= 3;
      riskScore = malicious ? random(70, 95) : random(35, 65);
      verdict = malicious ? "MALICIOUS" : "SUSPICIOUS";
      reason = `SMS contains urgency/action cues commonly used in phishing attacks. Detected: ${found.slice(0, 4).join(", ")}.`;
      recommendation = "BLOCK";
    }

    if (/bit\.ly|tinyurl|t\.co|goo\.gl/i.test(text)) {
      riskScore = Math.min(riskScore + 25, 100);
      patterns.push("shortened URL");
      verdict = riskScore >= 60 ? "MALICIOUS" : "SUSPICIOUS";
      recommendation = "BLOCK";
    }
  }

  // ── EMAIL ──
  else if (type === "email") {
    const text = req.body.text || "";
    const found = containsKeywords(text, [
      "password", "account", "suspended", "verify", "bank", "click here", "confirm"
    ]);
    patterns = found;

    if (found.length > 0) {
      riskScore = random(65, 95);
      verdict = "MALICIOUS";
      reason = `Email shows credential-harvesting patterns typical of phishing. Detected: ${found.join(", ")}.`;
      recommendation = "BLOCK";
    }
  }

  // ── PHONE ──
  else if (type === "phone") {
    const number = req.body.number || "";
    const digits = number.replace(/\D/g, "");

    if (number.includes("000")) {
      riskScore = random(55, 80);
      verdict = "SUSPICIOUS";
      reason = "Number contains repeated zeros — a common pattern in spoofed numbers.";
      patterns.push("repeated zeros");
      recommendation = "BLOCK";
    }

    if (digits.length < 7) {
      riskScore = random(70, 90);
      verdict = "MALICIOUS";
      reason = "Invalid phone number length.";
      patterns.push("invalid length");
      recommendation = "BLOCK";
    }
  }

  // ── FILE ──
  else if (type === "file") {
    const { fileName = "", fileSize = 0 } = req.body;

    const HIGH_RISK = [".exe", ".bat", ".apk", ".vbs", ".scr", ".msi", ".ps1"];
    const MED_RISK  = [".js", ".jar", ".zip", ".rar", ".7z", ".dmg", ".iso"];

    const ext = fileName.includes(".")
      ? "." + fileName.split(".").pop().toLowerCase()
      : "";

    if (HIGH_RISK.includes(ext)) {
      riskScore = random(75, 100);
      verdict = "MALICIOUS";
      reason = `High-risk executable detected (${ext}).`;
      patterns.push("high-risk extension");
      recommendation = "BLOCK";
    } else if (MED_RISK.includes(ext)) {
      riskScore = random(40, 70);
      verdict = "SUSPICIOUS";
      reason = `Potentially unsafe file type (${ext}).`;
      patterns.push("medium-risk extension");
      recommendation = "BLOCK";
    }
  }

  // ── URL ──
  else if (type === "url") {
    const url = req.body.url || "";
    const lower = url.toLowerCase();

    const found = containsKeywords(lower, URL_PHISHING_SIGNS);
    patterns = found;

    if (found.length > 0) {
      riskScore = random(60, 95);
      verdict = "MALICIOUS";
      reason = `URL contains phishing indicators: ${found.join(", ")}.`;
      recommendation = "BLOCK";
    }
  }

  return res.json({
    verdict,
    riskScore,
    reason,
    patterns,
    recommendation
  });
});

// ─── START SERVER ─────────────────────────────
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`CyberShield Node backend running on http://localhost:${PORT}`);
});