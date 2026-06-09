# Cashless Security Tester v6.3

Alat audit keamanan komprehensif untuk sistem cashless sekolah.
Mencakup **4 vektor serangan**: server, kartu fisik, ketahanan sistem, **jaringan lateral**.
Dual-mode: **Sederhana** (non-IT) & **Profesional** (tim IT/pentester).

> ⚠️ **Hanya untuk sistem yang Anda miliki/berwenang.**
> Setiap aktivitas di-log ke `evidence/<run_id>/log.jsonl` (hash-chained → tamper-evident).

---

## ✨ Yang Baru di v6.3 (skenario "share Wi-Fi")

Penyempurnaan untuk skenario **penyerang ada di Wi-Fi yang sama tapi tidak tahu arsitektur** (mis. siswa labkom & laptop kasir/bendahara berbagi Starlink):

| # | Fitur | Manfaat |
|---|-------|---------|
| 1 | **Network Audit module** (`network.py`) | Lateral port scan (SMB/RDP/SSH/MySQL/PostgreSQL/MongoDB/Redis/RDP), segmentation test (apakah subnet siswa bisa sentuh laptop kasir?), plaintext-HTTP detection, ARP neighbors (vendor heuristic), Wi-Fi environment (SSID open & duplicate). |
| 2 | **UID Replay flow** (kartu identitas-saja) | Wizard end-to-end untuk skenario "kartu hanya pegang UID, saldo di server": baca UID siswa target → tulis ke Magic Card → instruksi tap di kasir → verifikasi saldo via API → verdict. |
| 3 | **Hash-chained evidence log** | Setiap entry di `log.jsonl` punya `_prev` & `_hash`. Modifikasi log lama → chain rusak → terdeteksi via menu Evidence → Verifikasi. |
| 4 | **Password & token masking di body request/response** | Field `password`, `token`, `access_token`, `jwt`, `pin`, dll otomatis di-mask di evidence sebelum disimpan. Pola JSON `"access_token": "..."` di response juga di-mask. |
| 5 | **Weighted verdict** | `mass_assignment` / `default_creds` / `auth_bypass` / `sensitive_dump` punya bobot 3 (sekali sukses = CRITICAL). `amount_abuse` bobot 1 (sering false-positive). Threshold tidak lagi naive count. |
| 6 | **Indo-locale credentials** | Default credentials list ditambah pola sekolah Indonesia: `sekolah123`, `Sekolah@2024`, `kepsek/kepsek123`, `tu/tu123`, `Pancasila1`, dst. |
| 7 | **Mode Sederhana: daftar "TIDAK DIUJI"** | Setelah verdict, eksplisit list hal yang tidak diuji (Wi-Fi sniff, lateral movement, social engineering, UID replay, dll) supaya non-IT tidak salah confidence. |
| 8 | **Menu [4] Cek Jaringan** di Mode Sederhana | Wizard awam untuk segmentasi/plaintext/lateral — cocok untuk skenario WiFi-bersama. |

---

## 🎯 4 Vektor Serangan

| Goal Penyerang | Server | Kartu Fisik | Sistem | **Jaringan (WiFi-bersama)** |
|---|---|---|---|---|
| **Manipulasi saldo** | mass assignment, NoSQL injection, race condition | edit Value Block, clone Magic Card, **UID replay** | top-up loop tanpa auth | sniff plaintext HTTP → ambil token kasir |
| **Bypass autentikasi** | NoSQL `$ne`, JWT alg:none, default creds, proto pollution, type juggling | replay UID, dictionary key crack | session token replay | lateral via SMB/RDP/SSH terbuka di laptop kasir |
| **Merusak/DoS** | DoS flood, resource exhaustion, audit pollution | wipe kartu (DESTRUCTIVE) | flood transaksi | DoS ke server di subnet sebelah |
| **Pemetaan** | recon HTTP, fingerprint, crawler | dump+crack key | — | segmentation test, ARP neighbors, Wi-Fi env, plaintext check |

---

## 📦 Struktur (9 File Python + 3 Config JSON)

```
rfid_toolkit/
├── __init__.py        Package metadata
├── __main__.py        Mode picker + 9 menu pro (incl. Network Audit)
├── ui.py              Terminal output
├── core.py            HTTP/scope/KB/resolver/evidence(hash-chain)/AuthContext/WAFDetector
├── recon.py           Network scan (multi-subnet) + crawler discover + fingerprint
├── exploit.py         Server attacks + DoS + login helper + weighted verdict
├── card.py            Card attacks (Mifare via ACR122U/Pm3/Android) + UID replay
├── network.py         Lateral scan/segmentation/plaintext/Wi-Fi (skenario WiFi-bersama)
├── simple.py          Mode sederhana untuk non-IT (incl. menu Cek Jaringan)
└── data/
    ├── endpoints.json   Knowledge base endpoint per kategori
    ├── payloads.json    Payload + mifare_keys + dos_config + waf_signatures + lateral_ports
    └── scope.json       Authorized targets + path_overrides + consent
```

---

## 🚀 Menjalankan

```bash
pip install requests pyscard      # pyscard hanya untuk card attack
python -m rfid_toolkit
```

Saat startup tanya:
- **[1] Pemilik / Bendahara / Admin** → Mode Sederhana
- **[2] Tim IT / Pentester** → Mode Profesional

---

## 🟢 Mode Sederhana (Non-IT) — 3 Tombol

| Tombol | Fungsi |
|--------|--------|
| **[1] 🔍 Cek Keamanan Sekarang** | Wizard: Server / Kartu / DoS / Semua. Kalau punya akun siswa → tool login dulu untuk akurasi |
| **[2] 📊 Lihat Hasil Sebelumnya** | Buka laporan dari pemeriksaan terdahulu |
| **[3] ⚙️ Atur Sistem** | Set nama sekolah & alamat server (manual atau scan otomatis) |

**Verdict** dengan bahasa awam:
- 🔴 **Hacker bisa masuk sebagai admin tanpa password**
- 🟡 **WAF block — belum bisa pastikan aplikasi aman**
- 🟢 **Aman dari serangan yang diuji**

---

## 🔧 Mode Profesional (8 Menu)

| Menu | Fungsi |
|------|--------|
| **[1] 🔐 Authorization** | Scope + consent + **Set Token Manual** + **Login dengan Akun** + **Set Path Override** |
| **[2] 🎯 Recon** | Multi-subnet scan, fingerprint, **Crawler Discovery**, resolve endpoint |
| **[3] 💥 Exploit (Server)** | Auth bypass, default creds, mass assign, amount abuse, race, sensitive dump |
| **[4] 💳 Card Attack** | Dump, edit saldo, crack key, clone Magic Card, wipe, Pm3 autopwn |
| **[5] 💣 Destruction** | DoS flood, resource exhaustion, audit trail pollution |
| **[6] 🎬 Demo Mode** | Side-by-side: v0 (vuln) vs v1 (secure) |
| **[7] 📂 Evidence** | Lihat run history & evidence trail |
| **[8] ⚙️ Knowledge Base** | Lihat/reload `endpoints.json` + `payloads.json` |

---

## 🔑 AuthContext — Auth-First Attack Chain (Phase 1)

Sebelum v6.2, mass assignment / amount abuse / race condition selalu **INCONCLUSIVE** di sistem yang waras karena `/api/balance/{id}` butuh JWT — tool kirim tanpa token → 401 → tidak bisa baca saldo → tidak bisa verify.

Sekarang:

1. User klik menu Authorization → **Login dengan Akun** (atau **Set Token Manual** kalau punya JWT dari browser)
2. Tool simpan token di `AuthContext`
3. Setiap request berikutnya **otomatis** include `Authorization: Bearer ...`
4. Auto-skip pada login probe sendiri (`no_auth=True`) supaya brute force tidak ter-confuse

```
Auth state : Bearer eyJhbGc... [as siswa1001, role=student, via user_supplied]
```

Token & cookie ke-mask di evidence log untuk privacy.

---

## 🌐 Multi-Subnet Discovery (Phase 2)

Sebelumnya hanya scan `/24` dari WiFi user. Sekarang auto-baca:

| Sumber | Cara | Yang Ditemukan |
|--------|------|----------------|
| **Routing table** | `route print -4` (Win) / `ip -4 route` (Linux) | Subnet yang router sudah tahu |
| **Local interface** | `ipconfig` / `ip -4 addr` | Subnet di setiap NIC |
| **ARP cache** | `arp -a` | Host yang baru-baru ini dilihat |

User bisa supply extra CIDR manual:
```
Scan jaringan → "Subnet tambahan: 10.0.5.0/24, 172.16.0.0/24"
```

Limit per subnet 254 host (avoid scan terlalu besar untuk /16).

---

## 🕷️ Crawler Discovery (Phase 2)

Untuk endpoint custom seperti `/sekolahku/v3/masuk`:

1. GET `/`, parse `<a href>`, `<form action>`, `<script src>`
2. Fetch JS files, extract URL patterns: `fetch('/api/...')`, `axios.get('/api/...')`
3. Probe `/openapi.json`, `/swagger.json`, `/api/docs` — auto-extract dari OpenAPI spec
4. Filter path yg menarik (`/api/`, `/login`, `/balance`, dll)

User bisa **review hasil** lalu **add to overrides** lewat menu Authorization → Set Path Override.

---

## 🛡️ WAF Detector (Phase 3)

Klasifikasi response 5-tier:

| Verdict | Arti |
|---------|------|
| **APP_VULNERABLE** | 200 + payload eksekusi (atau DB error leak di 5xx) |
| **APP_SAFE** | 4xx tanpa signature WAF — aplikasi yang menolak |
| **WAF_BLOCKED** | 403/406/503 + signature WAF (cf-ray, x-amzn-requestid, dll) |
| **RATE_LIMITED** | 429 atau Retry-After header |
| **INCONCLUSIVE** | Timeout/no body |

**Signature support**: Cloudflare, AWS WAF, Imperva, Akamai, F5 BIG-IP, ModSecurity, Sucuri (extensible via `payloads.json` key `waf_signatures`).

**Implication non-IT**: kalau `WAF_BLOCKED`, verdict mode sederhana = 🟡 "BELUM BISA DIPASTIKAN", **bukan** 🟢 AMAN — supaya user tidak salah confidence.

---

## 🎬 Demo Server v2 (Phase 4)

`demo_server.js` di-rewrite total. Sekarang:

**Baseline Modern (kedua port)**:
- bcrypt password hash (bukan plaintext)
- JWT HS256 dengan secret 40+ char, expiry 1 jam
- Helmet headers
- express-rate-limit (5 login/menit per IP)
- Type validation strict (`Number.isInteger`, range check)
- Reject NoSQL operator dalam string fields

**Port 3000 — sengaja punya 4 bug realistic** (yang **harus** bisa di-exploit tool):
1. **Mass assignment** di `/api/topup` — `body.balance` overwrite tanpa whitelist
2. **Race condition** di `/api/debit` — read-then-write dengan delay 30ms
3. **IDOR** di `/api/users/:id` — auth ada, owner check tidak
4. **Secret leak** di `/api/health` — `NODE_ENV !== 'production'` salah arah

**Port 3001 — fully secure** (semua 4 bug fixed) untuk demo komparasi.

**Test akun**:
- `admin` / `AdminS3kolah!2024` (role: admin)
- `kasir01` / `KasirSekolah_2024` (role: kasir)
- `siswa1001` / `siswa12345` (role: student)

```bash
cd rfid_toolkit
npm install
node demo_server.js
```

---

## 🟢 UX Wizard Non-IT (Phase 5)

Setup wizard sekarang branching:
```
Apakah Anda tahu alamat server kasir?
  [1] Saya tahu alamat-nya  (ketik manual)
  [2] Saya tidak tahu — cari otomatis (~30-60 detik)
  [3] Batal
```

Pre-attack wizard:
```
Banyak pemeriksaan butuh tool MASUK ke sistem dulu (seperti siswa biasa).
Kalau Anda punya akun siswa untuk uji, masukkan supaya pemeriksaan lebih akurat.

Apakah Anda punya akun siswa untuk uji?
  Username: ____
  Password: ____  (tidak ditampilkan)
```

Tool login → token tersimpan → mass assignment / race condition / amount abuse **bisa diverifikasi**, tidak lagi INCONCLUSIVE massal.

---

## ⚙️ Memperluas Tanpa Ubah Kode

**Tambah path login custom** di `data/endpoints.json`:
```json
"login": { "candidates": ["/api/login", "/sekolahku/v3/auth"] }
```

**Tambah Mifare key** di `data/payloads.json`:
```json
"mifare_keys": ["FFFFFFFFFFFF", "MyCustomKey123"]
```

**Tambah signature WAF baru** di `data/payloads.json`:
```json
"waf_signatures": {
  "fastly": ["fastly-debug", "x-served-by"]
}
```

**Path override per target** di `data/scope.json`:
```json
"targets": [
  {"url": "http://kasir.sekolahku.id", "path_overrides": {"login": "/sekolahku/v3/auth"}}
]
```

Reload via menu **[8] Knowledge Base → Reload** — langsung pakai tanpa restart.

---

## 📋 Disiplin Penggunaan

1. **Hanya sistem milik/berwenang Anda**. Test sistem orang lain tanpa izin = ilegal.
2. **Berikan consent eksplisit** sebelum exploit (mode pro → ketik "YA SAYA SETUJU").
3. **Tambahkan target ke scope** — exploit refuse jalan jika out-of-scope.
4. **Card attack DESTRUKTIF (Wipe) auto-backup** sebelum eksekusi.
5. **DoS test** hanya saat off-peak — bisa membuat target lambat sementara.
6. **Token & cookie di-mask** di evidence log; tetap review sebelum bagi laporan.

---

## 🚦 Status Verdict

| Verdict | Arti | Tindakan |
|---------|------|----------|
| 🟢 **OK** | 0 attack berhasil, no WAF interference | Sistem AMAN dari yang diuji |
| 🟡 **HIGH** | 1-3 attack berhasil | Ada celah, perbaiki sebelum produksi |
| 🔴 **CRITICAL** | 4+ attack berhasil | Sangat rentan |
| 🛡️ **WAF_PROTECTED** | 2+ attack di-block WAF | Verdict app belum bisa disimpulkan — perlu test internal |
| ⚠️ **INCONCLUSIVE** | 3+ test tidak bisa diverifikasi | Cek pengaturan / login flow |

**Penting**: "AMAN" berarti "tidak rentan dari attack yang diuji". Tidak menjamin kebal dari semua serangan — XSS, SSRF, SSTI, supply chain, social engineering, 0-day **tidak diuji**.

---

## ⚠️ Limitasi Yang Diakui

| Limitation | Mitigasi |
|------------|----------|
| Cloudflare Bot Management aktif (JS challenge) | Tool akan dapat WAF_BLOCKED. Test internal direct ke origin. |
| mTLS / client cert | Manual config requests session di code (out-of-scope wizard) |
| gRPC / GraphQL custom | Out-of-scope. Tetap REST-focused. |
| Path full-random (UUID di URL) | Resolver akan menyerah dengan jujur. Pakai path override. |
| Server di belakang VPN | Connect VPN dulu sebelum jalankan tool. |
| 0-day di framework | Tidak ada signature — tool tidak claim "lengkap". |

**Klaim yang tool bisa dukung**:
> "Sistem aman dari **OWASP API Top 10 yang umum di sistem cashless sekolah** (BOLA/IDOR, mass assignment, race condition, weak auth, missing rate limit, security misconfig). Tidak menjamin kebal dari serangan target-spesifik atau 0-day."

---

## 🛠️ Hardware untuk Card Attack

| Hardware | Harga | Fungsi |
|----------|-------|--------|
| ACR122U USB | ~Rp 200rb | Read/write Mifare Classic, clone Magic Card |
| Magic Card / CUID | ~Rp 5rb/pcs | Target clone (UID changeable) |
| Proxmark3 Easy | ~Rp 500rb | Hardnested attack |
| Proxmark3 RDV4 | ~Rp 2jt | Versi pro |
| HP Android + NFC | (sudah ada) | Dump cepat via MIFARE Classic Tool |

Tool tetap berguna **tanpa hardware** — server attack & DoS jalan via HTTP.

---

## 📝 Lisensi

Internal tool — gunakan untuk audit sistem cashless sekolah Anda sendiri.
