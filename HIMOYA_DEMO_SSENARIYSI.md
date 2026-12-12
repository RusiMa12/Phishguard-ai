# PhishGuard AI — 5 Daqiqalik Jonli Himoya Demo Ssenariysi

Komissiya oldida loyihani ishonchli, tushunarli va amaliy tarzda ko'rsatish uchun tezkor yo'riqnoma.

---

## Oldindan Tayyorgarlik (Himoyadan 5 daqiqa oldin)

1. Brauzerda **3 ta tab**ni ochib tayyorlab qo'ying:
   - **Tab 1:** Jonli Veb-SOC — https://phishguard-soc.netlify.app
   - **Tab 2:** GitHub MLOps Actions — https://github.com/RusiMa12/Phishguard-ai/actions
   - **Tab 3 (ixtiyoriy):** API Swagger — https://phishguard-backend-production-8852fcc3.up.railway.app/docs
2. Telefoningizda yoki kompyuteringizda **Telegram Bot**ni oching: https://t.me/phishguard_soc_bot (`@phishguard_soc_bot`).
3. Google Chrome'da `chrome://extensions/` dan **`extension/`** papkasini yuklab qo'ying (jonli bloklashni ko'rsatish uchun).

---

## 5 Daqiqalik Jonli Namoyish Tartibi

### 1-daqiqa: Kirish va Real Veb-SOC Tahlili (`https://phishguard-soc.netlify.app`)
1. **Xavfsiz milliy saytni** tekshiring:
   - Kiriting: `https://kun.uz/uz/news` yoki `https://my.gov.uz/uz/service/123`
   - Natijani ko'rsating: **`0%–5% VERY_LOW (Xavfsiz)`**, SSL sertifikati va ishonchli domen signallari chiqadi.
2. **O'zbekiston bankini nishonga olgan fishing havolasini** tekshiring:
   - Kiriting: `https://payme-bonus-2026.xyz/login` (yoki `https://xn--pyme-e3d.uz/login` — Punycode gomoglif hujumi!)
   - Komissiyaga ko'rsating:
     - **Risk Score:** `85–100% CRITICAL`
     - **1.2M+ Gibrid AI natijasi:** `99.8% PHISHING` (`XGBoost Hist + 400k Char N-Gram TF-IDF`)
     - **Explainable AI (XAI):** qaysi belgi necha foiz xavf qo'shgani aniq grafikda ko'rinadi.
3. **1 bosishda PDF / YARA:**
   - **«YARA QOIDASI»** yoki **«PDF HISOBOT YUKLASH»** tugmasini bosib, darhol tayyor forensik hujjat chiqarishini ko'rsating.

---

### 2-daqiqa: O'zbekiston Brend Radari (Brand Radar) va Xarita
1. **Brend Radari** bo'limini oching va **`Payme`** yoki **`Click`** brendini skanerlang.
2. Tizim avtomatik ravishda `payme-bonus.uz`, `payme-verify.click`, kirillcha gomoglif (`xn--...`) kabi **25 ta potensial klon domenlarni** generatsiya qilib, 1.2M+ AI bilan tekshirib berishini ko'rsating.
3. **Kiber-Tahdidlar Xaritasi**da O'zbekiston (TAS-IX) va global hujumlar telemetriyasini ko'rsating.

---

### 3-daqiqa: Telegram SOC Bot va Android `.apk` Troyan Tahlili (`@phishguard_soc_bot`)
1. Telegram'da `@phishguard_soc_bot` ga yuboring:
   ```
   https://click-verify-card.top/auth
   ```
2. Bot **2–3 soniyada** (kompyuteringiz o'chiq bo'lsa ham, Railway bulutidan!) xavf xulosasi + **PDF ekspertiza hisoboti** + **Active Learning (`✅ Xavfsiz` / `🚨 Phishing`)** tugmalarini qaytaradi.
3. Agar qo'lda `To'ydan arxivi(7).jpeg.apk` yoki test `.exe` fayl bo'lsa, botga yoki veb-saytdagi **EXE / APK** bo'limiga tashlab ko'rsating — **ikkitomonlama kengaytma (`.jpeg.apk`)** va **SMS/Overlay bank troyani** ruxsatnomalarini darhol ushlashini ko'rsating.

---

### 4-daqiqa: Active Learning + Avtonom Haftalik MLOps (GitHub Actions)
1. Veb-saytda natija ostidagi **Active Learning** panelida (`✅ Xavfsiz` / `🚨 Phishing`) tugmasini bosing — bu foydalanuvchi fikrini `custom_urls.csv` ga saqlashini ayting.
2. **Tab 2** (GitHub Actions) ni oching va **`PhishGuard AI - Weekly MLOps Auto-Retrain`** tarixini ko'rsating (`2026-12-06` dagi yashil `success` ishga tushishi!).
   - Komissiyaga aytiladigan asosiy jumla: *"PhishGuard AI bir marta o'qitilib qotib qolgan model emas — har yakshanba kuni GitHub Actions yangi xalqaro PhishTank, CERT.PL va Phishing.Database bazalarini yuklab, 1,200,000 real yozuvda modelni qayta o'qitadi, sifat darvozasidan o'tkazadi va Railway serverini avtomatik yangilaydi."*

---

### 5-daqiqa: Chrome Kengaytmasi (Real vaqtda Bloklash) va Savol-Javob
1. Chrome manzil satriga **`http://payme-bonus-2026.xyz/login`** kiriting (yoki kengaytma popupini oching).
2. Sahifa ochilmasidan oldin **PhishGuard AI Kiber Qalqon** uni to'sib, qizil ogohlantirish (`blocked.html`) chiqarishini ko'rsating.

---

## Komissiya Berishi Mumkin Bo'lgan Savollarga Qisqa Javoblar

| Savol | Tayyor Javob |
| :--- | :--- |
| **AI nega aynan 1,200,000 ta URL da o'qitildi va nega aniqlik ~90.7%?** | Biz 3.53M+ real manbadan (Tranco 1M, Cisco Umbrella 1M, Phishing.Database, PhishTank, CERT.PL) 1:1 balanslangan, `/path` hiylasisiz halol baza tuzdik. Shunda model real hayotdagi ko'rilmagan 240,000 test URL da `0.9653` ROC-AUC va `7.85 ms` tezlik beradi (kichik bazalardagi kabi yodlab olish yo'q). |
| **VirusTotal bazasida yo'q yangi (Zero-Day) saytni qanday tutadi?** | **3 ta qatlam bilan:** (1) 1.2M+ Gibrid AI (`XGBoost + Char N-Gram`), (2) Real vaqtda **RDAP/WHOIS domen yoshi (`< 30 kun`) + SSL sertifikat** tekshiruvi, (3) **Risk Fusion** formulasi (`S_local >= 60%` bo'lsa, tashqi bazaning 0 natijasiga qaramay `80%` vazn lokal tahlilga beriladi). |
| **Fayllar (.exe/.apk) kompyuterga zarar yetkazmaydimi?** | Yo'q. **Pure In-Memory Static Analysis** — `pefile` va `pyaxmlparser` faylni xotirada baytma-bayt o'qiydi, hech qanday kod ishga tushirilmaydi (`execution = 0`). |
| **Server o'chib qolsa yoki internet bo'lmasa-chi?** | Frontend ichidagi **Edge Autonomous Engine** (`edge-engine.js`) va Chrome kengaytmasidagi lokal evristika avtonom tarzda ishlashda davom etadi. |
