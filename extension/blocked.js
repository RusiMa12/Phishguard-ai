document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get("url") || "Noma'lum manzil";
  const reasonsRaw = params.get("reasons");
  const brand = params.get("brand");

  const blockedUrlEl = document.getElementById("blocked-url");
  if (blockedUrlEl) blockedUrlEl.textContent = targetUrl;

  const listEl = document.getElementById("reasons-list");
  if (listEl) {
    listEl.innerHTML = "";

    if (brand) {
      const li = document.createElement("li");
      li.textContent = `Brend soxtalashtirilgan: Ushbu sayt '${brand.toUpperCase()}' rasmiy portali emas!`;
      listEl.appendChild(li);
    }

    if (reasonsRaw) {
      try {
        const reasons = JSON.parse(reasonsRaw);
        if (Array.isArray(reasons)) {
          reasons.slice(0, 3).forEach((r) => {
            const li = document.createElement("li");
            li.textContent = r;
            listEl.appendChild(li);
          });
        }
      } catch (_) {}
    }

    if (listEl.children.length === 0) {
      const li = document.createElement("li");
      li.textContent = "Zararli skriptlar yoki soxta avtorizatsiya formasi aniqlangan.";
      listEl.appendChild(li);
    }
  }

  document.getElementById("btn-back")?.addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = "https://www.google.com";
    }
  });

  document.getElementById("btn-proceed")?.addEventListener("click", () => {
    // Only allow safe http/https navigation to prevent javascript:/data: scheme injection
    if (!/^https?:\/\//i.test(targetUrl)) {
      window.location.href = "https://www.google.com";
      return;
    }
    chrome.runtime.sendMessage({ action: "allow_bypass", url: targetUrl }, () => {
      window.location.href = targetUrl;
    });
  });
});
