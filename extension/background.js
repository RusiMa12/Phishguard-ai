/**
 * PhishGuard AI - Background Service Worker (Manifest V3)
 * Real vaqt rejimida har bir ochilgan veb-sahifani fonda avtomatik tekshiradi.
 * 24/7 Railway 1.2M+ AI bulut serveri -> offline bo'lsa Edge Evristik fallback.
 */

const CLOUD_API_BASE = "https://phishguard-backend-production-8852fcc3.up.railway.app/api";
const LOCAL_API_BASE = "http://127.0.0.1:8000/api";
const scanCache = new Map();
const BYPASS_STORAGE_KEY = "phishguard_bypass_urls";

const TARGET_BRANDS = {
  paypal: "paypal.com", google: "google.com", apple: "apple.com",
  microsoft: "microsoft.com", telegram: "telegram.org", binance: "binance.com",
  payme: "payme.uz", click: "click.uz", uzum: "uzum.uz",
  kapitalbank: "kapitalbank.uz", hamkorbank: "hamkorbank.uz",
  agrobank: "agrobank.uz", sqb: "sqb.uz", nbu: "nbu.uz",
  anorbank: "anorbank.uz", tbcbank: "tbcbank.uz", soliq: "soliq.uz",
};
const SUSPICIOUS_TLDS = new Set(["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "site", "buzz", "cfd"]);
const SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update", "confirm", "banking", "password", "bonus", "gift"];

function edgeAnalyzeUrlFallback(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch (_) {
    return { risk_score: 0, risk_level: "VERY_LOW", classification: "Potentially Safe", reasons: [] };
  }
  const host = (u.hostname || "").toLowerCase();
  const fullLower = rawUrl.toLowerCase();
  const tld = host.split(".").pop() || "";
  let score = 0;
  const reasons = [];
  let brandImpersonation = null;

  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    score += 30;
    reasons.push("Domen o'rniga to'g'ridan-to'g'ri IP-manzil ishlatilgan");
  }
  if (host.startsWith("xn--") || host.includes(".xn--") || /[^\x00-\x7f]/.test(host)) {
    score += 30;
    reasons.push("Punycode / vizual o'xshash (homoglyph) soxta domen aniqlandi");
  }
  for (const [brand, official] of Object.entries(TARGET_BRANDS)) {
    if (fullLower.includes(brand) && host !== official && !host.endsWith("." + official)) {
      if (host.includes(brand) || u.pathname.toLowerCase().includes(brand)) {
        brandImpersonation = brand;
        score += 40;
        reasons.push(`Brend soxtalashtirilgan: '${brand.toUpperCase()}' rasmiy domeni (${official}) emas`);
        break;
      }
    }
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    score += 20;
    reasons.push(`Xavfli domen zonasi (.${tld}) firibgarlikda ko'p qo'llaniladi`);
  }
  const words = SUSPICIOUS_WORDS.filter((w) => fullLower.includes(w));
  if (words.length >= 2) {
    score += 20;
    reasons.push(`Shubhali kalit so'zlar birikmasi: ${words.slice(0, 4).join(", ")}`);
  }
  if (rawUrl.includes("@")) {
    score += 25;
    reasons.push("Haqiqiy manzilni yashiruvchi '@' belgisi mavjud");
  }
  if (u.protocol === "http:" && score >= 20) {
    score += 10;
    reasons.push("Shifrlanmagan HTTP ulanish");
  }

  score = Math.min(score, 100);
  const risk_level = score >= 80 ? "CRITICAL" : score >= 60 ? "HIGH" : score >= 40 ? "MEDIUM" : "LOW";
  const classification = score >= 60 ? "Potentially Malicious" : score >= 40 ? "Suspicious" : "Potentially Safe";
  return {
    risk_score: score,
    final_score: score,
    risk_level,
    classification,
    reasons,
    features: { brand_impersonation: brandImpersonation },
    mode: "edge_fallback",
  };
}

async function isUrlBypassed(url) {
  try {
    const res = await chrome.storage.local.get(BYPASS_STORAGE_KEY);
    const list = res[BYPASS_STORAGE_KEY] || [];
    return list.includes(url);
  } catch (_) {
    return false;
  }
}

async function addBypassUrl(url) {
  try {
    const res = await chrome.storage.local.get(BYPASS_STORAGE_KEY);
    const list = Array.isArray(res[BYPASS_STORAGE_KEY]) ? res[BYPASS_STORAGE_KEY] : [];
    if (!list.includes(url)) {
      list.push(url);
      await chrome.storage.local.set({ [BYPASS_STORAGE_KEY]: list.slice(-200) });
    }
  } catch (_) {}
}

async function analyzeWithFallback(url) {
  for (const base of [CLOUD_API_BASE, LOCAL_API_BASE]) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), base === CLOUD_API_BASE ? 4000 : 1500);
    try {
      const response = await fetch(`${base}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (response.ok) {
        return await response.json();
      }
    } catch (_) {
      clearTimeout(timer);
    }
  }
  return edgeAnalyzeUrlFallback(url);
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "loading" || !tab.url) return;
  const url = tab.url;

  if (
    url.startsWith("chrome://") ||
    url.startsWith("edge://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("about:") ||
    url.includes("127.0.0.1:8000") ||
    url.includes("localhost:8000") ||
    url.includes("phishguard-soc.netlify.app") ||
    url.includes("phishguard-backend-production-8852fcc3.up.railway.app") ||
    url.includes(chrome.runtime.id)
  ) {
    return;
  }

  if (await isUrlBypassed(url)) {
    chrome.action.setBadgeText({ tabId, text: "IGN" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#F59E0B" });
    return;
  }

  if (scanCache.has(url)) {
    handleScanResult(tabId, url, scanCache.get(url));
    return;
  }

  const data = await analyzeWithFallback(url);
  scanCache.set(url, data);
  handleScanResult(tabId, url, data);
});

function handleScanResult(tabId, url, data) {
  const score = data.final_score !== undefined ? data.final_score : (data.risk_score || 0);
  const isDangerous =
    score >= 60 ||
    data.risk_level === "HIGH" ||
    data.risk_level === "CRITICAL" ||
    data.classification === "Potentially Malicious";

  if (isDangerous) {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#EF4444" });

    let brand = data.features?.brand_impersonation || "";
    if (!brand && data.reasons) {
      const brandReason = data.reasons.find((r) => /brand/i.test(r));
      if (brandReason) {
        const m = brandReason.match(/brand.*?[':]\s*([a-zA-Z0-9_-]+)/i);
        if (m) brand = m[1];
      }
    }

    const blockedUrl =
      chrome.runtime.getURL("blocked.html") +
      `?url=${encodeURIComponent(url)}` +
      `&risk=${score}` +
      `&level=${encodeURIComponent(data.risk_level || "HIGH")}` +
      `&reasons=${encodeURIComponent(JSON.stringify(data.reasons || []))}` +
      `&brand=${encodeURIComponent(brand)}`;

    chrome.tabs.update(tabId, { url: blockedUrl });
  } else {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#10B981" });
  }
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "allow_bypass" && request.url) {
    addBypassUrl(request.url).then(() => sendResponse({ success: true }));
    return true;
  }
  if (request.action === "scan_url" && request.url) {
    analyzeWithFallback(request.url).then((data) => {
      scanCache.set(request.url, data);
      sendResponse({ data });
    });
    return true;
  }
  if (request.action === "get_cached" && request.url) {
    sendResponse({ data: scanCache.get(request.url) || null });
    return false;
  }
  return false;
});
