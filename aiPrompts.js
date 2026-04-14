// aiPrompts.js — AI prompt builder for CyberShield
// Works in both browser (window.buildPrompt) and Node/ES module

function buildPrompt(type, data) {
  switch (type) {
    case "sms":
      return `You are a cybersecurity threat detection AI. Analyze the following SMS message for phishing, scam, or fraud patterns.

SMS: "${data.text}"

Respond in JSON only (no markdown):
{
  "verdict": "SAFE" | "SUSPICIOUS" | "MALICIOUS",
  "riskScore": 0-100,
  "fraudProbability": "XX%",
  "reason": "Brief explanation of why flagged or cleared",
  "patterns": ["list", "of", "detected", "patterns"],
  "recommendation": "ALLOW" | "BLOCK"
}`;

    case "email":
      return `You are a cybersecurity threat detection AI. Analyze this email for phishing, impersonation, credential harvesting, or malicious intent.

Email Content: "${data.text}"

Respond in JSON only:
{
  "verdict": "SAFE" | "SUSPICIOUS" | "MALICIOUS",
  "riskScore": 0-100,
  "reason": "Brief explanation",
  "patterns": ["detected", "patterns"],
  "recommendation": "ALLOW" | "BLOCK"
}`;

    case "phone":
      return `You are a fraud detection AI. Assess this phone number for scam or spam likelihood based on number format, known patterns, and telltale signs.

Phone Number: "${data.number}"

Respond in JSON only:
{
  "verdict": "SAFE" | "SUSPICIOUS" | "MALICIOUS",
  "riskScore": 0-100,
  "reason": "Brief explanation",
  "recommendation": "ALLOW" | "BLOCK"
}`;

    case "file":
      return `You are a malware detection AI. Analyze this file metadata for security risk.

Filename: "${data.fileName}"
File Size: ${data.fileSize} KB
File Type: "${data.fileType || 'unknown'}"

Respond in JSON only:
{
  "verdict": "SAFE" | "SUSPICIOUS" | "MALICIOUS",
  "riskScore": 0-100,
  "reason": "Brief explanation based on extension and metadata",
  "patterns": ["detected", "risk", "factors"],
  "recommendation": "ALLOW" | "BLOCK"
}`;

    case "url":
      return `You are a URL/phishing detection AI. Analyze this URL for phishing, typosquatting, malicious redirects, or scam indicators.

URL: "${data.url}"

Respond in JSON only:
{
  "verdict": "SAFE" | "SUSPICIOUS" | "MALICIOUS",
  "riskScore": 0-100,
  "reason": "Brief explanation",
  "patterns": ["detected", "patterns"],
  "recommendation": "ALLOW" | "BLOCK"
}`;

    default:
      return `Analyze the following content for cybersecurity risk and respond in JSON: { "verdict": "SAFE"|"SUSPICIOUS"|"MALICIOUS", "riskScore": 0-100, "reason": "explanation" }
Content: "${data.text || JSON.stringify(data)}"`;
  }
}

// Export for Node.js / ES modules
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { buildPrompt };
}
if (typeof window !== 'undefined') {
  window.buildPrompt = buildPrompt;
}

export { buildPrompt };