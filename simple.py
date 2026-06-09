# -*- coding: utf-8 -*-
"""
simple.py — Mode Sederhana untuk non-IT (bendahara, admin sekolah, founder).

Hanya 3 tombol:
  [1] Cek Keamanan Sekarang     → wizard 1-2-3 lalu otomatis full chain
  [2] Lihat Hasil Sebelumnya     → list run + buka report.md
  [3] Atur Sistem                → cuma URL server & nama sekolah

Bahasa awam (bukan SQLi, race condition, dll):
  • "Hacker bisa masuk tanpa password"
  • "Saldo siswa bisa diubah-ubah"
  • "Data rahasia bisa dibaca siapa saja"
"""

import os
import time
from datetime import datetime

from . import core
from . import recon as recon_mod
from . import exploit
from .ui import (W, bersih, tunggu, tanya, konfirmasi, konfirmasi_tegas,
                 info, ok, fail, warn, header, line)


# ============================================================================
# TERJEMAHAN ATTACK → BAHASA AWAM
# ============================================================================

ATTACK_LABELS = {
    'auth_bypass': {
        'judul': 'Hacker bisa masuk sebagai admin tanpa password',
        'bahaya': 'Siapa saja bisa kontrol sistem (lihat & ubah semua data)',
        'solusi': 'Developer: pakai parameterized query, validasi tipe input, disable alg:none di JWT',
    },
    'default_creds': {
        'judul': 'Password default belum diganti',
        'bahaya': 'Hacker tinggal coba "admin/admin123" — langsung masuk',
        'solusi': 'Ganti semua password admin/kasir/bendahara dengan yang kuat (min 12 karakter)',
    },
    'mass_assignment': {
        'judul': 'Saldo bisa diubah dengan mengirim data tambahan di form',
        'bahaya': 'Siswa pintar bisa buat saldo dirinya jadi jutaan rupiah',
        'solusi': 'Developer: whitelist field yang boleh diterima, jangan auto-bind semua input ke database',
    },
    'amount_abuse': {
        'judul': 'Sistem menerima nilai aneh (minus, angka terlalu besar, huruf)',
        'bahaya': 'Bisa bikin saldo minus, overflow, atau error yang menguntungkan attacker',
        'solusi': 'Developer: validasi amount harus angka > 0, ada limit max, gunakan integer bukan float',
    },
    'race_condition': {
        'judul': 'Bisa belanja berkali-kali tapi saldo cuma terpotong sekali',
        'bahaya': 'Siswa pintar bisa keruk barang/makanan jauh lebih banyak dari saldo',
        'solusi': 'Developer: pakai database transaction + SELECT FOR UPDATE saat debit saldo',
    },
    'sensitive_dump': {
        'judul': 'Data rahasia (admin, password, saldo semua siswa) bisa dilihat siapa saja',
        'bahaya': 'Privacy siswa bocor, data login admin terlihat tanpa perlu login',
        'solusi': 'Developer: tambah cek login & role di semua endpoint sensitif',
    },
}


# ============================================================================
# BANNER MODE SEDERHANA
# ============================================================================

def banner_simple():
    bersih()
    scope = core.scope()
    s = scope.summary()
    school = scope.data.get("school_name", "")
    target = scope.data.get("simple_target", "")

    print(f"""{W.CY}{W.B}
  ╔══════════════════════════════════════════════════════════════════╗
  ║      🛡️   PEMERIKSA KEAMANAN SISTEM CASHLESS SEKOLAH           ║
  ║      Mode Sederhana · untuk Bendahara & Admin Sekolah          ║
  ╚══════════════════════════════════════════════════════════════════╝{W.R}

  {W.B}Sekolah     :{W.R} {W.GR}{school or '(belum diatur)'}{W.R}
  {W.B}Server kasir:{W.R} {W.GR}{target or '(belum diatur)'}{W.R}

{W.YL}  ──────────────────────────────────────────────────────────────────{W.R}

  {W.CY}[1]{W.R} {W.B}🔍 CEK KEAMANAN SEKARANG{W.R}
      {W.D}Periksa otomatis — apakah sistem cashless aman dari hacker?{W.R}
      {W.D}Hasil: 🟢 AMAN  /  🟡 PERLU PERHATIAN  /  🔴 BAHAYA{W.R}

  {W.CY}[2]{W.R} {W.B}📊 LIHAT HASIL SEBELUMNYA{W.R}
      {W.D}Buka laporan dari pemeriksaan-pemeriksaan terdahulu{W.R}

  {W.CY}[3]{W.R} {W.B}⚙️  ATUR SISTEM{W.R}
      {W.D}Atur alamat server kasir & nama sekolah{W.R}

  {W.CY}[9]{W.R} {W.D}Beralih ke Mode Profesional (untuk tim IT){W.R}
  {W.RD}[0]{W.R} Keluar
""")


# ============================================================================
# MENU 1: CEK KEAMANAN — Full guided wizard
# ============================================================================

def menu_cek_keamanan():
    """Wizard cek keamanan — user pilih jenis pemeriksaan dulu."""
    bersih()
    header("CEK KEAMANAN SISTEM CASHLESS", "🔍")

    print(f"""
  {W.B}Apa yang ingin Anda periksa?{W.R}

  {W.CY}[1]{W.R} 🌐 {W.B}Server Cashless{W.R}      {W.D}(login, saldo, API){W.R}
  {W.CY}[2]{W.R} 💳 {W.B}Kartu Fisik{W.R}          {W.D}(tap kartu di reader){W.R}
  {W.CY}[3]{W.R} 💣 {W.B}Tahan Banjir (DoS){W.R}   {W.D}(test ketahanan server){W.R}
  {W.CY}[4]{W.R} 📡 {W.B}Jaringan Sekolah{W.R}     {W.D}(Wi-Fi, isolasi, plaintext){W.R}
  {W.CY}[5]{W.R} 🔥 {W.B}Cek SEMUA{W.R}            {W.D}(paling lengkap, ~10 menit){W.R}

  {W.RD}[0]{W.R} Kembali
""")
    pilih = tanya("Pilih")
    if pilih == '0' or not pilih:
        return
    elif pilih == '1':
        _cek_server()
    elif pilih == '2':
        _cek_kartu()
    elif pilih == '3':
        _cek_dos()
    elif pilih == '4':
        _cek_jaringan()
    elif pilih == '5':
        _cek_semua()


def _cek_server():
    """Cek server (yang lama)."""
    bersih()
    header("CEK KEAMANAN SERVER", "🌐")

    # Pre-check: target sudah ada?
    target = core.scope().data.get("simple_target", "")
    school = core.scope().data.get("school_name", "")

    if not target:
        warn("Alamat server kasir belum diatur.")
        info("Mari kita atur dulu sebelum mulai pemeriksaan.")
        print()
        if not _setup_inline():
            return
        target = core.scope().data.get("simple_target", "")
        school = core.scope().data.get("school_name", "")

    print(f"""
  {W.B}Yang akan diperiksa:{W.R}

    1. {W.D}Apakah hacker bisa masuk sebagai admin tanpa password?{W.R}
    2. {W.D}Apakah password default (admin/admin) masih aktif?{W.R}
    3. {W.D}Apakah saldo siswa bisa diubah lewat trik?{W.R}
    4. {W.D}Apakah saldo bisa diubah tanpa login?{W.R}
    5. {W.D}Apakah bisa kirim "top-up minus" untuk hapus saldo?{W.R}
    6. {W.D}Apakah bisa belanja berkali-kali bayar sekali?{W.R}
    7. {W.D}Apakah data rahasia bisa dibaca siapa saja?{W.R}

  {W.B}Sekolah     :{W.R} {school}
  {W.B}Server kasir:{W.R} {target}
  {W.B}Estimasi    :{W.R} 2-5 menit
""")

    # IMPORTANT: Authorization gate untuk non-IT
    print(f"  {W.YL}{W.B}PENTING — IZIN PEMERIKSAAN{W.R}")
    print(f"  {W.YL}Pemeriksaan ini akan {W.B}MENGUJI nyata{W.YL} sistem cashless,")
    print(f"  termasuk mencoba masuk & mengubah saldo uji. Hanya boleh")
    print(f"  dilakukan pada sistem MILIK SENDIRI atau yang Anda berwenang.{W.R}")
    print()

    if not konfirmasi_tegas(
        "Saya yakin sistem ini milik sekolah saya & saya berhak mengujinya.",
        expected="YA SAYA BERHAK"
    ):
        warn("Pemeriksaan dibatalkan.")
        tunggu()
        return

    # Auto-grant ke scope (one-click setup)
    scope = core.scope()
    if not scope.is_in_scope(target):
        scope.add_target(target, label=school or "Sekolah", tags=['simple-mode'])
    if not scope.data.get("authorized"):
        scope.grant(f"Mode Sederhana — {school} — {datetime.now().isoformat()}")
    core.evidence().event("simple_audit_start",
                          school=school, target=target)

    # OPTIONAL: login dengan akun yang user kasih (bagi sistem yang require auth)
    auth = core.auth()
    if not auth.is_authenticated():
        print()
        info("Banyak pemeriksaan butuh tool MASUK ke sistem dulu (seperti siswa biasa).")
        info("Kalau Anda punya akun siswa untuk uji, masukkan supaya pemeriksaan lebih akurat.")
        print()
        if konfirmasi("Apakah Anda punya akun siswa untuk uji?"):
            user = tanya("Username (akun siswa)")
            import getpass
            try:
                pw = getpass.getpass(f"  {W.CY}Password (tidak ditampilkan):{W.R} ")
            except Exception:
                pw = tanya("Password")
            if user and pw:
                login_res = exploit.try_login_with_account(target, user, pw)
                if not login_res.get('success'):
                    warn("Login gagal — pemeriksaan akan tetap dijalankan tanpa login.")
                    info("Beberapa hasil mungkin 'TIDAK BISA DIPASTIKAN' (auth-required endpoint tidak teruji).")
        else:
            info("OK — pemeriksaan dijalankan tanpa login.")
            info("Beberapa endpoint yang butuh auth mungkin tidak teruji.")

    # Find a real student ID untuk attack target
    print()
    info("Sedang menyiapkan pemeriksaan...")
    students = recon_mod.list_students(target)
    if students and isinstance(students, list):
        first = students[0]
        sid = first.get('id') if isinstance(first, dict) else None
        student_label = (first.get('name') or first.get('nama')
                         or f"ID {sid}") if isinstance(first, dict) else "ID demo"
    else:
        sid = 1001
        student_label = "ID 1001 (default)"

    if sid is None:
        sid = 1001
        student_label = "ID 1001 (default)"

    info(f"Akan menguji dengan akun: {student_label}")
    print()

    if not konfirmasi("Mulai pemeriksaan sekarang?"):
        return

    # Execute full chain
    print()
    line("═", color=W.CY)
    print(f"  {W.B}{W.CY}MEMERIKSA SISTEM... mohon tunggu...{W.R}")
    line("═", color=W.CY)
    print()

    try:
        result = exploit.full_chain(target, student_id=int(sid),
                                     label=f"Sekolah {school}")
    except Exception as e:
        fail(f"Pemeriksaan gagal: {e}")
        tunggu()
        return

    # Translate hasil ke bahasa awam
    bersih()
    _show_simple_report(result, school, target, student_label)
    tunggu("Tekan Enter untuk lihat hasil rinci/laporan...")

    # Tampilkan rincian per kategori
    _show_detail_simple(result)
    tunggu()


def _show_simple_report(result, school, target, student_label):
    """Tampilkan ringkasan dengan traffic light + bahasa awam."""
    n_ok = result.get('success_count', 0)
    n_inc = result.get('inconclusive_count', 0)
    n_total = result.get('total', 0)
    verdict = result.get('verdict', 'INCONCLUSIVE')

    header("HASIL PEMERIKSAAN KEAMANAN", "📊")

    print(f"\n  {W.B}Sekolah     :{W.R} {school}")
    print(f"  {W.B}Server      :{W.R} {target}")
    print(f"  {W.B}Akun uji    :{W.R} {student_label}")
    print(f"  {W.B}Tanggal     :{W.R} {datetime.now().strftime('%d %B %Y, %H:%M')}")
    print()

    # Traffic light verdict
    if verdict == 'CRITICAL':
        print(f"  {W.RD}{W.B}🔴 BAHAYA — {n_ok} dari {n_total} celah keamanan terbukti{W.R}")
        print(f"  {W.RD}     Sistem ini SANGAT RAWAN diretas. Jangan dipakai dulu!{W.R}")
    elif verdict == 'HIGH':
        print(f"  {W.YL}{W.B}🟡 PERLU PERHATIAN — {n_ok} dari {n_total} celah ditemukan{W.R}")
        print(f"  {W.YL}     Ada celah yang harus segera diperbaiki sebelum dipakai.{W.R}")
    elif verdict == 'OK':
        if n_inc > 0:
            print(f"  {W.GR}{W.B}🟢 AMAN dari serangan dasar{W.R}")
            print(f"  {W.YL}     ({n_inc} pemeriksaan tidak bisa diverifikasi){W.R}")
        else:
            print(f"  {W.GR}{W.B}🟢 AMAN dari semua serangan dasar yang diuji{W.R}")
    else:  # INCONCLUSIVE
        print(f"  {W.YL}{W.B}⚠️  BELUM BISA DIPASTIKAN{W.R}")
        print(f"  {W.YL}     {n_inc} pemeriksaan tidak bisa diverifikasi.{W.R}")
        print(f"  {W.YL}     Periksa: alamat server benar & ID siswa valid.{W.R}")
    print()

    # Hitungan
    print(f"  {W.B}Ringkasan:{W.R}")
    n_safe = n_total - n_ok - n_inc

    print(f"    🔴 Bahaya nyata     : {n_ok}")
    print(f"    🟢 Aman             : {n_safe}")
    print(f"    ⚠️  Tidak terverifikasi: {n_inc}")
    print()

    # Disclaimer kuat — supaya user non-IT tidak salah confidence
    print(f"  {W.YL}{W.B}Yang TIDAK diuji di pemeriksaan ini (penting!):{W.R}")
    print(f"  {W.D}    • Sniffing Wi-Fi / MITM (penyerang yg share Wi-Fi){W.R}")
    print(f"  {W.D}    • Lateral movement ke laptop kasir (RDP/SMB/SSH){W.R}")
    print(f"  {W.D}    • Akses fisik ke laptop bendahara (USB stick, dll){W.R}")
    print(f"  {W.D}    • Social engineering (phishing ke kasir/bendahara){W.R}")
    print(f"  {W.D}    • Cloning kartu siswa untuk impersonasi (UID replay){W.R}")
    print(f"  {W.D}    • Backup database bocor / share folder{W.R}")
    print(f"  {W.D}    • 0-day pada framework / library{W.R}")
    print(f"  {W.YL}  → Untuk skenario WiFi-bersama, jalankan juga [4] Cek Jaringan{W.R}")
    print(f"  {W.YL}  → Untuk kartu sebagai identitas, jalankan [2] Cek Kartu → UID Replay{W.R}")
    print()

    # Report file
    rp = result.get('report_path')
    if rp:
        info(f"Laporan rinci: {rp}")


def _show_detail_simple(result):
    """Detail per attack dengan bahasa awam."""
    bersih()
    header("RINCIAN PEMERIKSAAN", "📋")
    print()

    items = [
        ('auth_bypass',     result['details'].get('auth_bypass', {})),
        ('default_creds',   result['details'].get('default_creds', {})),
        ('mass_assignment', result['details'].get('mass_assignment', {})),
        ('amount_abuse',    result['details'].get('amount_abuse', {})),
        ('race_condition',  result['details'].get('race_condition', {})),
        ('sensitive_dump',  result['details'].get('sensitive_dump', {})),
    ]

    for key, r in items:
        label = ATTACK_LABELS.get(key, {})
        judul = label.get('judul', key)

        if r.get('success'):
            icon = f"{W.RD}🔴 BAHAYA  {W.R}"
            print(f"  {icon} {judul}")
            print(f"      {W.D}Dampak : {label.get('bahaya', '-')}{W.R}")
            print(f"      {W.D}Solusi : {label.get('solusi', '-')}{W.R}")
        elif r.get('inconclusive'):
            icon = f"{W.YL}⚠️  BELUM   {W.R}"
            print(f"  {icon} {judul}")
            print(f"      {W.D}Tidak bisa diverifikasi (cek pengaturan){W.R}")
        else:
            icon = f"{W.GR}🟢 AMAN    {W.R}"
            print(f"  {icon} {judul}")
        print()


def _cek_kartu():
    """Cek keamanan kartu fisik (untuk non-IT)."""
    from . import card
    bersih()
    header("CEK KEAMANAN KARTU FISIK", "💳")

    print(f"""
  {W.B}Pemeriksaan kartu cashless siswa.{W.R}

  Yang akan diperiksa:
    1. Apakah ada reader USB tersambung?
    2. Apakah kartu pakai password/key default? (mudah dibaca siapa saja)
    3. Apakah saldo bisa diubah lewat kartu?
    4. Apakah kartu bisa di-clone?

  {W.D}Yang Anda butuhkan:{W.R}
    • Reader NFC USB (ACR122U) — Rp 200rb di marketplace
    • Kartu cashless siswa untuk diuji
""")

    if not konfirmasi("Lanjut cek kartu?"):
        return

    # Step 1: Cek hardware
    print()
    info("Memeriksa hardware...")
    hw = card.check_hardware()
    if not hw['acr122u']:
        warn("Reader USB tidak terdeteksi!")
        info("Pastikan ACR122U/reader NFC tersambung & driver terinstall.")
        tunggu()
        return

    # Step 2: Test crack key dictionary
    print()
    input(f"  {W.YL}Tempel kartu siswa di reader, lalu tekan Enter...{W.R}")
    found_keys = card.crack_key_dict()
    n_cracked = len(found_keys) if found_keys else 0

    # Step 3: Read balance
    print()
    info("Mencoba baca saldo dari kartu...")
    balances = card.read_balance()

    # Step 4: Verdict
    bersih()
    header("HASIL PEMERIKSAAN KARTU", "📊")

    if n_cracked == 16:
        verdict = "🔴 BAHAYA"
        verdict_color = W.RD
        msg = "Kartu pakai password DEFAULT untuk semua sector"
        risk = "Siapa saja dengan reader Rp 200rb bisa baca/ubah isi kartu"
    elif n_cracked > 8:
        verdict = "🟡 PERLU PERHATIAN"
        verdict_color = W.YL
        msg = f"{n_cracked} dari 16 sector pakai password default"
        risk = "Sebagian data kartu bisa dibaca tanpa effort"
    elif n_cracked > 0:
        verdict = "🟡 PERLU PERHATIAN"
        verdict_color = W.YL
        msg = f"Beberapa sector ({n_cracked}/16) pakai password default"
        risk = "Sector yang terbuka mungkin bisa dibaca"
    else:
        verdict = "🟢 AMAN"
        verdict_color = W.GR
        msg = "Tidak ada password default yang berhasil"
        risk = "Kartu pakai key custom — perlu effort lebih untuk crack"

    print(f"\n  {verdict_color}{W.B}{verdict}{W.R}")
    print(f"  {verdict_color}{msg}{W.R}")
    print(f"  {W.D}Dampak: {risk}{W.R}")
    print()

    if balances:
        info(f"Saldo terbaca dari kartu ({len(balances)} value block):")
        for b, v in balances:
            print(f"    Block {b}: Rp {v:,}")
        if n_cracked > 0:
            warn("Karena key default berhasil, saldo BISA diubah dengan reader yang sama")
    else:
        info("Tidak ditemukan format saldo standar di kartu")
        info("(saldo mungkin disimpan di server, kartu hanya untuk ID — ini AMAN)")

    print()
    tunggu()


def _cek_dos():
    """Cek tahan banjir untuk non-IT."""
    bersih()
    header("CEK TAHAN BANJIR (DoS)", "💣")

    target = core.scope().data.get("simple_target", "")
    if not target:
        warn("Atur alamat server kasir dulu di menu [3] Atur Sistem")
        tunggu()
        return

    print(f"""
  {W.B}Apa yang akan diuji:{W.R}
  Mengirim banyak request ke server kasir untuk lihat apakah:
    • Server tetap responsif saat 'banjir' request
    • Atau server lambat / mati / error

  {W.D}Lama uji: 10 detik{W.R}
  {W.D}Setelah uji selesai, server akan kembali normal.{W.R}

  {W.YL}{W.B}PERINGATAN:{W.R}
  {W.YL}Jangan jalankan saat jam operasional kasir aktif.{W.R}
  {W.YL}Pilih jam istirahat atau di luar jam sekolah.{W.R}
""")

    if not konfirmasi_tegas(
        "Saya yakin ini sistem milik sekolah & sekarang bukan jam operasional",
        expected="YA SAYA BERHAK"
    ):
        info("Dibatalkan")
        tunggu()
        return

    # Auto-grant scope
    scope = core.scope()
    if not scope.is_in_scope(target):
        scope.add_target(target, label=scope.data.get("school_name", "school"),
                         tags=['simple-mode'])
    if not scope.data.get("authorized"):
        scope.grant("Mode Sederhana DoS test")

    from . import exploit
    print()
    info(f"Test {target} selama 10 detik...")
    print()
    result = exploit.dos_flood(target, duration_sec=10, threads=15)

    # Translate ke bahasa awam
    bersih()
    header("HASIL TES TAHAN BANJIR", "📊")

    if result.get('server_died'):
        verdict = "🔴 BAHAYA"
        c = W.RD
        msg = "Server MATI setelah dibanjiri"
        risk = "Hacker bisa bikin sistem cashless tidak bisa dipakai (DoS)"
    elif result.get('error_rate', 0) > 0.5:
        verdict = "🔴 BAHAYA"
        c = W.RD
        msg = f"Lebih dari 50% request error ({result.get('error_rate', 0)*100:.0f}%)"
        risk = "Saat ramai, kasir mungkin tidak bisa proses transaksi"
    elif result.get('slowdown', 1) > 5:
        verdict = "🟡 PERLU PERHATIAN"
        c = W.YL
        msg = f"Server jadi {result.get('slowdown', 1):.1f}× lebih lambat"
        risk = "Antrian transaksi bisa menumpuk saat ramai"
    else:
        verdict = "🟢 AMAN"
        c = W.GR
        msg = "Server tetap responsif saat dibanjiri"
        risk = "Sistem tahan beban tinggi"

    print(f"\n  {c}{W.B}{verdict}{W.R}")
    print(f"  {c}{msg}{W.R}")
    print(f"  {W.D}Dampak: {risk}{W.R}")
    print()

    info(f"Total request   : {result.get('total', 0)}")
    info(f"Error/timeout   : {result.get('errors', 0)}")
    info(f"Response sebelum: {result.get('baseline_ms', 0)} ms")
    info(f"Response sesudah: {result.get('after_ms', 0)} ms")
    print()
    tunggu()


def _cek_semua():
    """Cek server + kartu + DoS sekaligus."""
    info("Akan menjalankan: Cek Server → Cek Kartu → Tes Tahan Banjir → Cek Jaringan")
    if not konfirmasi("Estimasi waktu: 8-15 menit. Lanjut?"):
        return
    _cek_server()
    print()
    info("Lanjut ke pemeriksaan kartu...")
    time.sleep(2)
    _cek_kartu()
    print()
    info("Lanjut ke tes tahan banjir...")
    time.sleep(2)
    _cek_dos()
    print()
    info("Lanjut ke pemeriksaan jaringan...")
    time.sleep(2)
    _cek_jaringan()


# ============================================================================
# CEK JARINGAN — untuk skenario Wi-Fi sharing (siswa labkom & kasir)
# ============================================================================

def _cek_jaringan():
    """Cek apakah jaringan sekolah memisahkan subnet siswa dari subnet kasir/admin."""
    from . import network as net_mod

    bersih()
    header("CEK KEAMANAN JARINGAN SEKOLAH", "📡")

    target = core.scope().data.get("simple_target", "")
    if not target:
        warn("Atur alamat server kasir dulu di menu [3] Atur Sistem")
        tunggu()
        return

    print(f"""
  {W.B}Apa yang akan diperiksa:{W.R}

    1. Apakah laptop ini bisa "sentuh" laptop kasir/server?
       (Kalau dijalankan dari laptop labkom dan jawabannya BISA → bocor)
    2. Apakah ada port yang terbuka di laptop kasir (RDP, SMB, MySQL)?
    3. Apakah komunikasi pakai HTTP polos (bisa di-sniff Wireshark)?
    4. SSID Wi-Fi sekitar — ada yang mencurigakan?

  {W.D}Catatan: lebih bermanfaat kalau Anda menjalankan ini DARI komputer{W.R}
  {W.D}labkom (yang dipakai siswa) untuk menguji isolasi sebenarnya.{W.R}
""")

    if not konfirmasi("Mulai pemeriksaan jaringan?"):
        return

    # Fase 1 — segmentasi
    print()
    seg = net_mod.segmentation_test(target) or {}

    # Fase 2 — plaintext check
    print()
    plaintext = net_mod.check_plaintext_http(target) or {}

    # Fase 3 — port lateral (hanya kalau target reachable)
    lateral = []
    if seg.get('verdict') != 'SEGMENTED':
        print()
        lateral = net_mod.lateral_scan_host(target) or []

    # Fase 4 — Wi-Fi environment
    print()
    networks = net_mod.wifi_environment() or []

    # ── Verdict ────────────────────────────────────────────────────────
    bersih()
    header("HASIL PEMERIKSAAN JARINGAN", "📊")

    findings = []
    if seg.get('verdict') == 'LEAKED':
        findings.append("🔴 Jaringan tidak terisolasi: subnet ini bisa langsung "
                        "menyentuh laptop kasir/server. Setiap perangkat di "
                        "Wi-Fi yang sama bisa mencoba serangan lateral.")
    elif seg.get('verdict') == 'SAME_SUBNET':
        findings.append("🟡 Tester & target di subnet yang sama. Cek apakah "
                        "router memang menempatkan kasir & labkom di subnet "
                        "berbeda.")

    if plaintext.get('plaintext'):
        findings.append("🔴 Komunikasi server pakai HTTP polos (tanpa TLS). "
                        "Siapa pun di Wi-Fi yang sama bisa menggunakan "
                        "Wireshark untuk membaca password / token sesi.")

    crit_ports = [p for p in lateral if p.get('severity') in ('CRITICAL', 'HIGH')]
    if crit_ports:
        names = ', '.join(f"{p['port']}/{p['service']}" for p in crit_ports[:5])
        findings.append(f"🔴 Port berbahaya terbuka di server/laptop kasir: "
                        f"{names}. Ini permukaan serang ekstra di luar API.")

    open_ssids = [n['ssid'] for n in networks if 'open' in str(n.get('auth', '')).lower()]
    if open_ssids:
        findings.append(f"🟡 Ada Wi-Fi terbuka di sekitar: {open_ssids[:3]}. "
                        f"Pastikan kasir/admin tidak nyambung ke SSID ini.")

    if not findings:
        print(f"\n  {W.GR}{W.B}🟢 AMAN — tidak ada temuan jaringan signifikan{W.R}")
        print(f"  {W.GR}     Subnet siswa nampaknya terpisah dari kasir.{W.R}")
    else:
        print(f"\n  {W.YL}{W.B}TEMUAN ({len(findings)}):{W.R}\n")
        for f_ in findings:
            print(f"  • {f_}")
            print()

    print()
    info("Yang TIDAK diuji di pemeriksaan ini:")
    print(f"  {W.D}  • ARP spoofing / MITM aktif (bukan hanya pasif){W.R}")
    print(f"  {W.D}  • Crack password Wi-Fi sekolah{W.R}")
    print(f"  {W.D}  • Rogue access point / evil twin{W.R}")
    print(f"  {W.D}  • Brute-force RDP/SSH yang terbuka (etika & legal){W.R}")

    core.evidence().event("simple_network_audit",
                          target=target, findings=findings,
                          segmentation=seg.get('verdict'),
                          plaintext=plaintext.get('plaintext'),
                          lateral_count=len(lateral))
    tunggu()


# ============================================================================

def menu_lihat_hasil():
    bersih()
    header("HASIL PEMERIKSAAN SEBELUMNYA", "📊")

    runs = core.evidence().list_runs()
    if not runs:
        warn("Belum ada hasil pemeriksaan tersimpan.")
        info("Jalankan menu [1] CEK KEAMANAN dulu.")
        tunggu()
        return

    # Filter only runs that have report.md
    runs_with_report = []
    for r in runs:
        report = os.path.join("evidence", r, "report.md")
        if os.path.exists(report):
            ts = datetime.strptime(r, "%Y%m%d_%H%M%S") if len(r) == 15 else None
            ts_str = ts.strftime('%d %b %Y, %H:%M') if ts else r
            runs_with_report.append((r, ts_str, report))

    if not runs_with_report:
        warn("Ada run sebelumnya tapi tidak punya laporan.")
        info("Jalankan menu [1] CEK KEAMANAN untuk membuat laporan baru.")
        tunggu()
        return

    print()
    line("─", width=68)
    print(f"  {W.B}{'#':<3}{'Tanggal & Jam':<22}{'File':<40}{W.R}")
    line("─", width=68)
    for i, (run_id, ts_str, path) in enumerate(runs_with_report[:15], 1):
        print(f"  {i:<3}{ts_str:<22}{path}")
    line("─", width=68)
    print()

    p = tanya("Pilih nomor untuk buka (0=kembali)")
    if p == '0' or not p:
        return
    try:
        idx = int(p) - 1
        if 0 <= idx < len(runs_with_report):
            _, _, path = runs_with_report[idx]
            _show_report_file(path)
        else:
            warn("Nomor tidak valid")
    except ValueError:
        warn("Input bukan angka")
    tunggu()


def _show_report_file(path):
    """Tampilkan isi report.md di terminal (formatted)."""
    bersih()
    header(f"LAPORAN: {os.path.basename(path)}", "📄")
    print()
    try:
        with open(path, encoding='utf-8') as f:
            for ln in f:
                ln = ln.rstrip('\n')
                if ln.startswith('# '):
                    print(f"  {W.B}{W.CY}{ln[2:]}{W.R}")
                elif ln.startswith('## '):
                    print(f"\n  {W.B}{W.YL}▸ {ln[3:]}{W.R}")
                elif ln.startswith('|'):
                    # Table — render as is, dim
                    print(f"  {W.D}{ln}{W.R}")
                elif ln.startswith('- '):
                    print(f"    • {ln[2:]}")
                elif ln.startswith('```'):
                    continue
                else:
                    print(f"  {ln}")
        print()
        info(f"File: {path}")
    except Exception as e:
        fail(f"Tidak bisa baca: {e}")


# ============================================================================
# MENU 3: ATUR SISTEM
# ============================================================================

def menu_atur():
    while True:
        bersih()
        header("ATUR SISTEM", "⚙️")

        scope = core.scope()
        school = scope.data.get("school_name", "")
        target = scope.data.get("simple_target", "")

        print(f"""
  {W.B}Pengaturan saat ini:{W.R}

    Nama sekolah  : {W.GR}{school or '(belum diatur)'}{W.R}
    Server kasir  : {W.GR}{target or '(belum diatur)'}{W.R}

  {W.CY}[1]{W.R} Atur nama sekolah
  {W.CY}[2]{W.R} Atur alamat server kasir
  {W.CY}[3]{W.R} Tes koneksi ke server
  {W.RD}[0]{W.R} Kembali
""")

        p = tanya("Pilih")
        if p == '0' or not p:
            return
        elif p == '1':
            n = tanya("Nama sekolah", school)
            if n:
                scope.data["school_name"] = n
                scope._save()
                ok(f"Nama sekolah disimpan: {n}")
            tunggu()
        elif p == '2':
            # Pakai wizard branching (manual / auto-scan)
            _setup_inline()
        elif p == '3':
            _test_connection_simple()


def _test_connection_simple():
    target = core.scope().data.get("simple_target", "")
    if not target:
        warn("Atur alamat server dulu.")
        tunggu()
        return

    print()
    info(f"Mengetes koneksi ke {target}...")
    http = core.http()
    http.set_enforce_scope(False)
    try:
        r = http.get(target, timeout=5)
    finally:
        http.set_enforce_scope(True)

    if r is None:
        fail("Tidak bisa terhubung ke server.")
        info("Periksa: alamat benar & laptop terhubung jaringan yang sama.")
    else:
        ok(f"Server merespon dengan baik (HTTP {r.status_code})")
        # Coba list students juga sebagai sanity check
        students = recon_mod.list_students(target)
        if students:
            ok(f"Berhasil baca {len(students)} data siswa untuk uji.")
        else:
            warn("Server hidup tapi belum bisa baca data siswa.")
            info("Mungkin endpoint berbeda — bisa konsultasi ke developer.")
    tunggu()


# ============================================================================
# Setup inline (saat user belum atur target di menu cek keamanan)
# ============================================================================

def _setup_inline():
    """Quick setup tanpa balik ke menu — return True jika sukses."""
    scope = core.scope()

    n = tanya("Nama sekolah", scope.data.get("school_name", ""))
    if n:
        scope.data["school_name"] = n

    print(f"""
  {W.YL}Apakah Anda tahu alamat server kasir?{W.R}

  {W.CY}[1]{W.R} {W.B}Saya tahu alamat-nya{W.R} (ketik manual)
  {W.CY}[2]{W.R} {W.B}Saya tidak tahu — cari otomatis{W.R} (~30-60 detik)
  {W.CY}[3]{W.R} Batal
""")
    pilihan = tanya("Pilih")
    url = ""
    if pilihan == '1':
        print(f"\n  {W.D}Contoh format alamat:{W.R}")
        print(f"  {W.D}  http://192.168.1.100:3000     (IP dengan port){W.R}")
        print(f"  {W.D}  http://kasir.sekolahku.id     (nama domain){W.R}\n")
        url = tanya("Alamat server kasir", scope.data.get("simple_target", ""))
    elif pilihan == '2':
        from . import recon as recon_mod
        servers = recon_mod.scan_network()
        if not servers:
            warn("Tidak ada server ditemukan.")
            info("Tip: pastikan laptop Anda terhubung ke jaringan yang sama dengan server kasir.")
            tunggu()
            return False
        # Filter cashless saja kalau ada
        cashless = [s for s in servers if s.get('is_cashless')]
        candidates = cashless if cashless else servers[:10]
        print()
        for i, s in enumerate(candidates, 1):
            mark = " (kemungkinan cashless)" if s.get('is_cashless') else ""
            print(f"  {W.CY}[{i}]{W.R} {s['url']}{mark}")
        idx = tanya("Pilih nomor server", "1")
        try:
            url = candidates[int(idx) - 1]['url']
            ok(f"Dipilih: {url}")
        except (ValueError, IndexError):
            warn("Pilihan tidak valid.")
            tunggu()
            return False
    else:
        return False

    if not url:
        warn("Alamat server tidak boleh kosong.")
        tunggu()
        return False
    if not url.startswith('http'):
        url = 'http://' + url
    scope.data["simple_target"] = url
    scope._save()
    ok("Pengaturan disimpan.")
    return True


# ============================================================================
# MAIN LOOP — MODE SEDERHANA
# ============================================================================

def run_simple_mode():
    """Loop utama mode sederhana."""
    while True:
        banner_simple()
        choice = tanya("Pilih")

        if choice == '0' or not choice:
            print(f"\n  {W.GR}Selesai. Terima kasih!{W.R}\n")
            return 'exit'
        elif choice == '1':
            menu_cek_keamanan()
        elif choice == '2':
            menu_lihat_hasil()
        elif choice == '3':
            menu_atur()
        elif choice == '9':
            return 'switch_pro'
        else:
            fail(f"Pilihan tidak ada: '{choice}'")
            time.sleep(1)
