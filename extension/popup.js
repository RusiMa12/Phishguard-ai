document.addEventListener("DOMContentLoaded", async () => {
  const urlEl = document.getElementById("tab-url");
  const scoreValEl = document.getElementById("score-val");
  const scoreCircleEl = document.getElementById("score-circle");
  const statusBadgeEl = document.getElementById("status-badge");
  const statusDescEl = document.getElementById("status-desc");
  const rescanBtn = document.getElementById("btn-rescan");

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) {
    urlEl.textContent = "Faol sahifa topilmadi";
    return;
  }

  urlEl.textContent = tab.url;

  if (!/^https?:\/\//i.test(tab.url)) {
    scoreCircleEl.style.borderColor = "#10b981";
    scoreValEl.style.color = "#10b981";
    scoreValEl.textContent = "SYS";
    statusBadgeEl.style.color = "#10b981";
    statusBadgeEl.textContent = "TIZIM SAHIFASI";
    statusDescEl.textContent = "Ichki brauzer sahifasi — xavfsiz";
    rescanBtn.disabled = true;
    return;
  }

  async function scanUrl(url) {
    statusBadgeEl.textContent = "Tahlil qilinmoqda...";
    statusDescEl.textContent = "AI neyron tarmoqlari va evristik tekshiruv ishlamoqda";

    chrome.runtime.sendMessage({ action: "scan_url", url }, (resp) => {
      if (resp && resp.data) {
        renderResult(resp.data);
      } else {
        statusBadgeEl.textContent = "Xatolik";
        statusDescEl.textContent = "Sahifani tahlil qilib bo'lmadi";
      }
    });
  }

  function renderResult(data) {
    const score = data.final_score !== undefined ? data.final_score : (data.risk_score || 0);
    scoreValEl.textContent = `${score}%`;

    if (score >= 60) {
      scoreCircleEl.style.borderColor = "#ef4444";
      scoreCircleEl.style.background = "rgba(239, 68, 68, 0.15)";
      scoreValEl.style.color = "#ef4444";
      statusBadgeEl.style.color = "#ef4444";
      statusBadgeEl.textContent = "XAVFLI FISHING!";
      statusDescEl.textContent =
        data.reasons && data.reasons.length > 0
          ? data.reasons[0]
          : "Saytda xavfli firibgarlik belgilari mavjud";
    } else if (score >= 30) {
      scoreCircleEl.style.borderColor = "#f59e0b";
      scoreCircleEl.style.background = "rgba(245, 158, 11, 0.15)";
      scoreValEl.style.color = "#f59e0b";
      statusBadgeEl.style.color = "#f59e0b";
      statusBadgeEl.textContent = "SHUBHALI SAYT";
      statusDescEl.textContent =
        data.reasons && data.reasons.length > 0
          ? data.reasons[0]
          : "Ehtiyot bo'ling, saytda noaniq xavf belgilari bor";
    } else {
      scoreCircleEl.style.borderColor = "#10b981";
      scoreCircleEl.style.background = "rgba(16, 185, 129, 0.15)";
      scoreValEl.style.color = "#10b981";
      statusBadgeEl.style.color = "#10b981";
      statusBadgeEl.textContent = "XAVFSIZ SAYT";
      statusDescEl.textContent = "Shubhali fishing yoki tahdid belgilari aniqlanmadi";
    }
  }

  rescanBtn.addEventListener("click", () => scanUrl(tab.url));
  scanUrl(tab.url);
});
