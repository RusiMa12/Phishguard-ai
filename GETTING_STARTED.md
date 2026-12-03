# PhishGuard AI — Ishga tushirish qo'llanmasi (Getting Started)

**PhishGuard AI** — bu **1,200,000+ real URL/phishing korpusida** o'qitilgan Gibrid AI (`XGBoost Histogram + Char N-Gram TF-IDF`), PE/EXE & APK statik/dinamik tahlil, YARA 4.x qoidalar generatori, `.UZ` Brand Radar, Chrome kengaytmasi va Telegram SOC botini o'z ichiga olgan kiberxavfsizlik platformasi.

> **Tayyor modellar repozitoriyda mavjud:** `models/url_model.pkl` (`10.15 MB`, ROC-AUC `0.9653`) va `models/exe_model.pkl` (`0.07 MB`) allaqachon o'qitilgan holda keladi — serverni ishga tushirish bilan darhol ishlaydi.

---

## 1. Tezkor ishga tushirish (2 ta usul)

### A) To'g'ridan-to'g'ri Python orqali (mahalliy kompyuterda)

```powershell
cd backend
pip install -r requirements.txt
python -m uvicorn main:app --reload --port 8000
```

Brauzerda **`http://127.0.0.1:8000/`** manzilini oching — frontend va backend yagona serverdan ishlaydi.

### B) Docker orqali

Loyihaning bosh papkasida:
```bash
docker compose up --build
```
So'ng **`http://localhost:8000/`** ni oching. Modellar, skan tarixi va PDF hisobotlar (`models/`, `data/`, `reports/`) mahalliy papkada saqlanib qoladi.

### C) Jonli bulut versiyasi (Netlify Autonomous Edge SOC)

- Manzil: **https://phishguard-soc.netlify.app**
- Backend o'chiq bo'lganda ham `frontend/edge-engine.js` brauzer ichida URL, EXE/PE, APK, Brand Radar va YARA tahlillarini avtonom tarzda bajaradi.

---

## 2. Konfiguratsiya (`backend/.env`)

Agar `backend/.env` fayli bo'lmasa, `backend/.env.example` dan nusxa oling:

```powershell
copy backend\.env.example backend\.env
```

Asosiy sozlamalar:
- `VIRUSTOTAL_API_KEY` — VirusTotal API v3 kaliti (ixtiyoriy; bo'lmasa lokal AI + Rule Engine ishlaydi).
- `TELEGRAM_BOT_TOKEN` — Telegram SOC bot tokeni (`backend/main.py` ishga tushganda bot fonda avtomatik ulanadi).
- `REDIS_URL` — Redis manzili (ixtiyoriy; Redis bo'lmasa avtomatik `in-memory` kesh/rate-limiter ishlaydi).
- `API_KEY_REQUIRED` — `false` (ochiq/demo rejim) yoki `true` (RBAC kalit tekshiruvi).

---

## 3. 1.2M+ AI modelini qayta o'qitish va Haftalik MLOps

### Mahalliy kompyuterda 1 bosishda qayta o'qitish:
Loyiha ildizida **`retrain_1m_ai.bat`** faylini ishga tushiring yoki terminalda:

```powershell
cd backend
python -X utf8 build_1m_dataset.py --target-size 1200000
python -X utf8 train_1m_model.py
python -X utf8 verify_url_model.py
```

- `build_1m_dataset.py` — **Tranco 1M, Cisco Umbrella 1M, Phishing.Database, PhishTank, OpenPhish, CERT.PL, URLhaus** va `.uz` brendlaridan `1,200,000` ta balanslangan real yozuv yig'adi (`dataset/urls_1m_real.csv.gz`).
- `train_1m_model.py` — 34 ta strukturaviy belgi (`XGBoost Hist`) + `400k Char N-Gram TF-IDF` gibrid modelini o'qitib `models/url_model.pkl` ga saqlaydi.
- `verify_url_model.py` — **MLOps Quality Gate** (`Accuracy ≥ 85%`, `ROC-AUC ≥ 0.90`, hajm `≤ 45 MB`, `.uz` benchmark).

### Avtomatik Haftalik MLOps (GitHub Actions):
- Workflow: `.github/workflows/weekly_mlops_retrain.yml`
- **Har yakshanba `03:00 UTC` (Toshkent `08:00`)** da GitHub Actions avtomatik ravishda eng yangi real phishing bazalarini tortib, modelni qayta o'qitadi, sifat tekshiruvidan o'tkazadi va `models/url_model.pkl` ni `main` branchga yangilab qo'yadi.
- Istalgan vaqtda GitHub **Actions → `PhishGuard AI - Weekly MLOps Auto-Retrain` → `Run workflow`** orqali qo'lda ishga tushirish ham mumkin.

### EXE (PE) ML modelini qayta o'qitish (ixtiyoriy):
```powershell
cd backend
python -X utf8 build_exe_dataset.py
python -X utf8 train_exe_model.py
```

---

## 4. Chrome Kengaytmasi (Browser Extension)

1. Chrome brauzerida `chrome://extensions/` sahifasini oching.
2. Yuqori o'ng burchakdan **Developer mode** ni yoqing.
3. **Load unpacked** tugmasini bosib, loyihadagi **`extension/`** papkasini tanlang.
4. Kengaytma har bir ochilayotgan sahifani real vaqtda tekshiradi va xavfli saytni avtomatik bloklaydi.

---

## 5. VirusTotal holatlari (`virustotal.status`)

- `"not_configured"` — `VIRUSTOTAL_API_KEY` kiritilmagan yoki `YOUR_API_KEY_HERE` holatida turibdi.
- `"unavailable"` — tarmoq xatosi yoki VirusTotal bepul API limiti tugagan (`4 so'rov/daq`, `500/kun`).
- `"not_found"` — kalit ishlayapti, lekin bu URL/fayl VirusTotal bazasida hali mavjud emas (**xato emas**, lokal AI natijasi ko'rsatiladi).
- `"completed"` — VirusTotal hisoboti muvaffaqiyatli olindi.

---

## 6. Testlarni ishga tushirish

```powershell
cd backend
python test_integration.py
```

---

## 7. Telefonda ochish (bir xil Wi-Fi tarmog'ida)

Serverni barcha tarmoq interfeyslariga ochib ishga tushiring:
```powershell
cd backend
python -m uvicorn main:app --host 0.0.0.0 --port 8000
```

Kompyuter IP-manzilini aniqlang (`ipconfig` → `IPv4 Address`, masalan `192.168.1.34`) va telefon brauzerida oching:
```
http://192.168.1.34:8000/
```

**Agar ulanmasa:**
1. **Windows Defender Firewall** da Python uchun Private va Public tarmoqlarga ruxsat bering.
2. Kompyuter va telefon **bitta Wi-Fi** da ekanligini tekshiring (4G/5G mobil internetda emas).
3. Jamoat/universitet Wi-Fi tarmoqlarida **AP Isolation** yoqilgan bo'lishi mumkin — bunday holda telefon hotspotidan yoki Netlify jonli havolasidan foydalaning.
