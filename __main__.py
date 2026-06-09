# -*- coding: utf-8 -*-
"""
RFID Cashless Security Tester v6.0 — Entry Point.

Authorization gate + 6 menu utama:
  [1] Authorization (manage scope, consent)
  [2] Recon (scan, fingerprint, resolve)
  [3] Exploit (attack — semua kena scope check)
  [4] Demo Mode (v0 vs v1)
  [5] Evidence (run history)
  [6] Knowledge Base (lihat/reload data/*.json)

Jalankan: python -m rfid_toolkit
"""

import logging
import os
import sys
from datetime import datetime
from urllib.parse import urlparse

from . import core
from . import recon as recon_mod
from . import exploit
from .ui import (W, banner, bersih, tunggu, tanya, konfirmasi,
                 konfirmasi_tegas, info, ok, fail, warn, header, line, subhead)


# ============================================================================
# MENU 5: DESTRUCTION (DoS, Resource Exhaust, Audit Pollution)
# ============================================================================

def menu_destruction():
    if not core.scope().data.get("authorized"):
        bersih()
        header("DESTRUCTION", "💣")
        fail("AUTHORIZATION belum diberikan!")
        tunggu()
        return

    while True:
        bersih()
        header("DESTRUCTION — DoS / Resource / Audit Attacks", "💣")
        print(f"""
  {W.RD}{W.B}⚠ PERINGATAN: Test ini bisa membuat target down/lambat sementara{W.R}
  {W.D}  Hanya jalankan di sistem yang Anda berwenang & saat off-peak{W.R}

  {W.CY}[1]{W.R} DoS Flood (banjiri request, ukur availability)
  {W.CY}[2]{W.R} Resource Exhaustion (10MB body, deep nested, dll)
  {W.CY}[3]{W.R} Audit Trail Pollution (banjiri log dgn transaksi noise)
  {W.RD}[0]{W.R} Kembali
""")
        p = tanya("Pilih")
        if p == '0' or not p:
            return

        url = _select_target()
        if not url:
            tunggu()
            continue

        if p == '1':
            duration = tanya("Durasi (detik)", "10")
            threads = tanya("Threads paralel", "20")
            try:
                exploit.dos_flood(url, int(duration), int(threads))
            except ValueError:
                fail("Input harus angka")
        elif p == '2':
            exploit.resource_exhaustion(url)
        elif p == '3':
            sid = tanya("ID siswa target", "1001")
            n = tanya("Jumlah transaksi noise", "100")
            try:
                exploit.audit_pollution(url, int(sid), int(n))
            except ValueError:
                fail("Input harus angka")
        else:
            warn("Pilihan invalid")
        tunggu()


# ============================================================================
# MENU 10: NETWORK (lateral scan, segmentation, plaintext, Wi-Fi)
# ============================================================================

def menu_network():
    if not core.scope().data.get("authorized"):
        bersih()
        header("NETWORK AUDIT", "🌐")
        fail("AUTHORIZATION belum diberikan!")
        info("Buka menu [1] Authorization → [1] Berikan persetujuan dulu.")
        tunggu()
        return

    while True:
        bersih()
        header("NETWORK AUDIT — Lateral / Segmentation / Wi-Fi", "🌐")
        print(f"""
  {W.D}Modul ini menutup gap "penyerang ada di Wi-Fi yang sama".{W.R}
  {W.D}Hanya recon pasif — tidak melakukan ARP spoof / MITM aktif.{W.R}

  {W.CY}[1]{W.R} Lateral Scan (port SMB/RDP/SSH/DB di host target)
  {W.CY}[2]{W.R} Segmentation Test (apakah subnet ini bisa ke target?)
  {W.CY}[3]{W.R} Plaintext HTTP Check (komunikasi tanpa enkripsi)
  {W.CY}[4]{W.R} ARP Neighbors (siapa di Wi-Fi sekarang)
  {W.CY}[5]{W.R} Wi-Fi Environment (SSID, OPEN, dupe BSSID)
  {W.CY}[6]{W.R} {W.YL}Audit Lengkap untuk Target{W.R} (gabungan 1+2+3)
  {W.RD}[0]{W.R} Kembali
""")
        p = tanya("Pilih")
        if p == '0' or not p:
            return

        from . import network as net_mod

        if p == '1':
            url = _select_target() or tanya("IP/URL target")
            if url:
                net_mod.lateral_scan_host(url)
            tunggu()
        elif p == '2':
            url = _select_target() or tanya("IP/URL target")
            if url:
                net_mod.segmentation_test(url)
            tunggu()
        elif p == '3':
            url = _select_target() or tanya("URL target")
            if url:
                net_mod.check_plaintext_http(url)
            tunggu()
        elif p == '4':
            net_mod.arp_neighbors()
            tunggu()
        elif p == '5':
            net_mod.wifi_environment()
            tunggu()
        elif p == '6':
            url = _select_target() or tanya("IP/URL target")
            if url:
                net_mod.network_audit_target(url)
            tunggu()
        else:
            warn("Pilihan invalid")
            tunggu()


# ============================================================================
# MODE PICKER — Pilih sederhana (non-IT) atau profesional (tim IT)
# ============================================================================

def pick_mode():
    """Tampilkan pemilih mode di awal aplikasi."""
    bersih()
    print(f"""{W.CY}{W.B}
  ╔══════════════════════════════════════════════════════════════════╗
  ║      🛡️   CASHLESS SECURITY TESTER  v6.0                       ║
  ╚══════════════════════════════════════════════════════════════════╝{W.R}

  {W.B}Anda menggunakan alat ini sebagai siapa?{W.R}

  {W.CY}[1]{W.R} 👨‍🏫 {W.B}Pemilik / Bendahara / Admin Sekolah{W.R}
      {W.D}Mode Sederhana — bahasa awam, hanya 3 tombol{W.R}
      {W.D}Hasil: 🟢 AMAN  /  🟡 PERLU PERHATIAN  /  🔴 BAHAYA{W.R}

  {W.CY}[2]{W.R} 🔧 {W.B}Tim IT / Pentester{W.R}
      {W.D}Mode Profesional — istilah teknis, scope mgmt, evidence trail{W.R}
      {W.D}Pakai: SQLi, IDOR, race condition, JWT, dll{W.R}
""")
    while True:
        p = tanya("Pilih (1=Sederhana, 2=Profesional)").strip()
        if p == '1':
            return 'simple'
        elif p == '2':
            return 'pro'
        else:
            fail("Pilih 1 atau 2")


# ============================================================================
# LOGGING
# ============================================================================

def _setup_logging():
    os.makedirs("logs", exist_ok=True)
    log_file = os.path.join("logs", f"tester_{datetime.now().strftime('%Y%m%d')}.log")
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
        handlers=[logging.FileHandler(log_file, encoding='utf-8')],
    )


# ============================================================================
# MENU 1: AUTHORIZATION
# ============================================================================

CONSENT_TEMPLATE = """
Saya, sebagai pemilik / pihak yang berwenang atas sistem cashless di scope ini,
memberikan izin tertulis kepada operator alat ini untuk:

  • Melakukan scanning, probing, dan eksploitasi keamanan secara terkontrol
  • Mengirim payload SQL injection, brute force, race condition, dan sejenis
  • Mengubah data uji (saldo, transaksi) di lingkungan target
  • Menyimpan bukti (request/response) untuk keperluan audit

Saya memahami bahwa:
  • Aktivitas ini bersifat OFFENSIVE TESTING dan dapat memengaruhi data
  • Hanya target di daftar scope yang akan diuji
  • Semua aktivitas dicatat di evidence/<run_id>/
  • Saya bertanggung jawab atas keputusan menjalankan tool ini
"""


def menu_authorization():
    while True:
        bersih()
        header("AUTHORIZATION & SCOPE MANAGEMENT", "🔐")

        scope = core.scope()
        s = scope.summary()
        auth = core.auth()

        print(f"""
  {W.B}Run ID         :{W.R} {W.D}{s['run_id']}{W.R}
  {W.B}Authorized     :{W.R} {W.GR + 'YES' + W.R if s['authorized'] else W.RD + 'NO' + W.R}
  {W.B}Targets        :{W.R} {s['targets']} di scope
  {W.B}Auth state     :{W.R} {auth.summary()}

  {W.CY}[1]{W.R} Berikan persetujuan legal (consent)
  {W.CY}[2]{W.R} Tambahkan target ke scope
  {W.CY}[3]{W.R} Lihat daftar target
  {W.CY}[4]{W.R} Hapus target dari scope
  {W.CY}[5]{W.R} Cabut authorization (revoke)
  {W.CY}[6]{W.R} Mulai run baru (reset run_id & scope)
  {W.CY}[7]{W.R} {W.YL}Set Token Manual{W.R} (paste JWT/Bearer)
  {W.CY}[8]{W.R} {W.YL}Login dengan Akun{W.R} (username + password)
  {W.CY}[9]{W.R} Set Path Override (custom endpoint per kategori)
  {W.CY}[c]{W.R} Clear AuthContext (logout)
  {W.RD}[0]{W.R} Kembali
""")

        p = tanya("Pilih")
        if p == '0' or not p:
            return
        elif p == '1':
            _grant_consent()
        elif p == '2':
            _add_target()
        elif p == '3':
            _list_targets()
            tunggu()
        elif p == '4':
            _remove_target()
        elif p == '5':
            if konfirmasi("Cabut authorization? (target tetap tersimpan)"):
                core.scope().revoke()
                ok("Authorization dicabut.")
            tunggu()
        elif p == '6':
            if konfirmasi("Mulai run baru? Run sebelumnya tetap di evidence/"):
                new_id = core.scope().new_run()
                ok(f"Run baru: {new_id}")
                # Re-init evidence
                core.init()
            tunggu()
        elif p == '7':
            _set_token_manual()
        elif p == '8':
            _login_with_creds()
        elif p == '9':
            _set_path_override()
        elif p.lower() == 'c':
            auth.clear()
            ok("AuthContext dibersihkan (logout).")
            tunggu()


def _set_token_manual():
    bersih()
    header("SET TOKEN MANUAL", "🎫")
    print(f"""
  Paste token (mis. JWT, Bearer token, atau API key) yang Anda dapat dari:
    • Login lewat browser → DevTools → Network → cek header 'Authorization'
    • Login lewat app → cek storage/preferences
    • API key yang diberikan IT sekolah

  Token akan di-inject otomatis ke setiap request berikutnya.
""")
    token = tanya("Token (boleh dengan atau tanpa 'Bearer ')").strip()
    if not token:
        warn("Dibatalkan")
        tunggu()
        return
    # Strip 'Bearer ' kalau user paste lengkap
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    scheme = tanya("Scheme (Bearer/Basic/Custom)", "Bearer")
    header_name = tanya("Header name", "Authorization")
    auth = core.auth()
    auth.set_manual(token, scheme=scheme, header=header_name)
    auth.username = tanya("Label/username (opsional)", "")
    ok(f"Token disimpan: {auth.summary()}")
    core.evidence().event("auth_set_manual", scheme=scheme,
                          header=header_name, label=auth.username)
    tunggu()


def _login_with_creds():
    bersih()
    header("LOGIN dengan Akun", "🔑")
    print(f"""
  Login pakai akun valid yang Anda punya (mis. akun siswa test
  atau akun admin yang sekolah berikan untuk testing).

  Sukses → token tersimpan, exploit berikutnya pakai token itu.
""")
    url = _select_target()
    if not url:
        return
    username = tanya("Username")
    if not username:
        warn("Dibatalkan")
        tunggu()
        return
    import getpass
    try:
        password = getpass.getpass(f"  {W.CY}Password (tidak ditampilkan):{W.R} ")
    except Exception:
        password = tanya("Password")
    if not password:
        warn("Dibatalkan")
        tunggu()
        return

    exploit.try_login_with_account(url, username, password)
    tunggu()


def _set_path_override():
    bersih()
    header("SET PATH OVERRIDE", "🗺️")
    scope = core.scope()
    targets = scope.list_targets()
    if not targets:
        warn("Belum ada target di scope.")
        tunggu()
        return

    # Pilih target
    print()
    for i, t in enumerate(targets, 1):
        print(f"  {W.CY}[{i}]{W.R} {t['url']} ({t.get('label', '')})")
    p = tanya("Pilih target")
    try:
        idx = int(p) - 1
        target = targets[idx]
    except (ValueError, IndexError):
        warn("Pilihan invalid")
        tunggu()
        return

    # Pilih kategori
    kb = core.kb()
    categories = list(kb.endpoints.get("categories", {}).keys())
    print()
    print(f"  {W.B}Kategori endpoint:{W.R}")
    for i, c in enumerate(categories, 1):
        print(f"    {W.CY}[{i}]{W.R} {c}")
    p2 = tanya("Pilih kategori")
    try:
        cat = categories[int(p2) - 1]
    except (ValueError, IndexError):
        warn("Pilihan invalid")
        tunggu()
        return

    print()
    print(f"  {W.D}Contoh path: /sekolahku/v3/login (gunakan {{id}} untuk parameter ID){W.R}")
    path = tanya(f"Path override untuk '{cat}'")
    if not path:
        warn("Dibatalkan")
        tunggu()
        return
    if not path.startswith('/'):
        path = '/' + path

    # Save ke target
    overrides = target.setdefault("path_overrides", {})
    overrides[cat] = path
    scope._save()

    # Clear resolver cache supaya pakai override baru
    core.resolver().clear_cache(target['url'])
    ok(f"Override disimpan: {cat} → {path}")
    info("Resolver cache di-clear; attack berikutnya pakai path ini.")
    tunggu()


def _grant_consent():
    scope = core.scope()
    bersih()
    header("CONSENT — PERSETUJUAN LEGAL", "📜")
    print(CONSENT_TEMPLATE)

    nama = tanya("Nama pemberi izin")
    if not nama:
        warn("Dibatalkan (nama kosong)")
        tunggu()
        return

    org = tanya("Sekolah/Organisasi")

    print()
    if konfirmasi_tegas(
        "Anda akan memberikan persetujuan untuk pentest pada target di scope.\n"
        "  Aktivitas ini IRREVERSIBLE dapat memengaruhi data dan dicatat permanen.",
        expected="YA SAYA SETUJU",
    ):
        consent_text = f"Diberikan oleh: {nama} | {org} | {datetime.now().isoformat()}"
        scope.grant(consent_text)
        core.evidence().event("consent_granted",
                              by=nama, organization=org, text=consent_text)
        print()
        ok("Authorization GRANTED")
        info(f"Tercatat di evidence dan scope.json")
    else:
        warn("Consent dibatalkan (string tidak cocok)")
    tunggu()


def _add_target():
    bersih()
    header("TAMBAH TARGET KE SCOPE", "➕")
    url = tanya("URL target (contoh: http://192.168.1.100:3000)")
    if not url:
        return
    label = tanya("Label/keterangan", "production-v0")
    tags_str = tanya("Tags (comma-separated, opsional)", "")
    tags = [t.strip() for t in tags_str.split(",") if t.strip()]

    if core.scope().add_target(url, label, tags):
        ok(f"Target ditambahkan ke scope.")
        info(f"URL: {url}  |  Label: {label}")
    else:
        warn("Target sudah ada di scope (atau URL invalid).")
    tunggu()


def _list_targets():
    targets = core.scope().list_targets()
    if not targets:
        warn("Belum ada target di scope.")
        return

    print()
    line("─", width=68)
    print(f"  {W.B}{'#':<3}{'URL':<35}{'Label':<20}{'Tags':<10}{W.R}")
    line("─", width=68)
    for i, t in enumerate(targets, 1):
        tags = ",".join(t.get('tags', []))
        print(f"  {i:<3}{t['url']:<35}{t.get('label', '')[:20]:<20}{tags[:10]:<10}")
    line("─", width=68)


def _remove_target():
    targets = core.scope().list_targets()
    if not targets:
        warn("Tidak ada target untuk dihapus.")
        tunggu()
        return
    _list_targets()
    p = tanya("Nomor target untuk dihapus (0=batal)")
    try:
        idx = int(p) - 1
        if 0 <= idx < len(targets):
            url = targets[idx]['url']
            if konfirmasi(f"Hapus {url}?"):
                core.scope().remove_target(url)
                ok("Target dihapus.")
        else:
            warn("Nomor invalid")
    except ValueError:
        warn("Input bukan angka")
    tunggu()


def _select_target():
    """Helper: minta user pilih target dari scope. Return URL atau None."""
    targets = core.scope().list_targets()
    if not targets:
        warn("Belum ada target di scope. Tambahkan dulu di menu Authorization.")
        return None
    if len(targets) == 1:
        return targets[0]['url']

    _list_targets()
    p = tanya("Pilih nomor target")
    try:
        idx = int(p) - 1
        if 0 <= idx < len(targets):
            return targets[idx]['url']
    except ValueError:
        pass
    warn("Pilihan invalid")
    return None


# ============================================================================
# MENU 2: RECON
# ============================================================================

def menu_recon():
    while True:
        bersih()
        header("RECON — Discovery & Fingerprint", "🎯")
        print(f"""
  {W.CY}[1]{W.R} Scan jaringan (multi-subnet, auto-discover dari routing/ARP)
  {W.CY}[2]{W.R} Lihat subnet kandidat (sebelum scan)
  {W.CY}[3]{W.R} Fingerprint target (deteksi tech stack)
  {W.CY}[4]{W.R} Resolve semua kategori endpoint
  {W.CY}[5]{W.R} {W.YL}Crawler Discovery{W.R} (parse HTML/JS/Swagger)
  {W.CY}[6]{W.R} Ambil daftar siswa
  {W.CY}[7]{W.R} Cek saldo siswa tertentu
  {W.RD}[0]{W.R} Kembali
""")
        p = tanya("Pilih")
        if p == '0' or not p:
            return
        elif p == '1':
            extra = tanya("Subnet tambahan untuk discoverabis (comma-separated CIDR, opsional)", "")
            extra_list = [s.strip() for s in extra.split(",") if s.strip()] if extra else None
            servers = recon_mod.scan_network(extra_subnets=extra_list)
            if servers and konfirmasi("Tambahkan kandidat cashless ke scope?"):
                for s in servers:
                    if s.get('is_cashless'):
                        core.scope().add_target(s['url'],
                                                label=f"discovered-{s['ip']}",
                                                tags=['discovered'])
                ok("Target discovered ditambahkan ke scope.")
            tunggu()
        elif p == '2':
            subs = recon_mod.discover_subnets()
            if not subs:
                warn("Tidak ada subnet ditemukan")
            else:
                print()
                for s in subs:
                    srcs = ",".join(s['sources'])
                    print(f"  • {s['cidr']:20s} (source: {srcs})")
            tunggu()
        elif p == '3':
            url = _select_target() or tanya("URL target")
            if url:
                if not url.startswith('http'):
                    url = 'http://' + url
                recon_mod.fingerprint(url)
            tunggu()
        elif p == '4':
            url = _select_target()
            if url:
                recon_mod.resolve_all(url)
            tunggu()
        elif p == '5':
            url = _select_target()
            if url:
                recon_mod.crawler_discover(url)
            tunggu()
        elif p == '6':
            url = _select_target()
            if url:
                students = recon_mod.list_students(url)
                recon_mod.print_students_table(students)
            tunggu()
        elif p == '7':
            url = _select_target()
            if url:
                sid = tanya("ID siswa", "1001")
                try:
                    bal = recon_mod.get_balance(url, int(sid))
                    if bal is not None:
                        ok(f"Saldo siswa {sid}: Rp {bal:,}")
                    else:
                        fail("Tidak bisa baca saldo")
                except ValueError:
                    fail("ID harus angka")
            tunggu()


# ============================================================================
# MENU 3: EXPLOIT
# ============================================================================

def menu_exploit():
    if not core.scope().data.get("authorized"):
        bersih()
        header("EXPLOIT — Real Attack", "💥")
        fail("AUTHORIZATION belum diberikan!")
        info("Buka menu [1] Authorization → [1] Berikan persetujuan dulu.")
        tunggu()
        return

    while True:
        bersih()
        header("EXPLOIT — Real Attack (Authorized Only)", "💥")
        print(f"""
  {W.CY}[1]{W.R} Auth Bypass (NoSQL inj, type juggle, JWT alg:none, proto pollution)
  {W.CY}[2]{W.R} Default Credentials (brute force kredensial standar)
  {W.CY}[3]{W.R} Mass Assignment (inject field balance/role di body JSON)
  {W.CY}[4]{W.R} Amount Abuse (overflow, NaN, type confusion, negative)
  {W.CY}[5]{W.R} Race Condition (50-200 threads, barrier sync, multi-round)
  {W.CY}[6]{W.R} Sensitive Dump + Header Bypass
  {W.B}[7]{W.R} {W.YL}🔥 FULL ATTACK CHAIN{W.R} (semua sekaligus)
  {W.RD}[0]{W.R} Kembali
""")
        p = tanya("Pilih attack")
        if p == '0' or not p:
            return

        url = _select_target()
        if not url:
            tunggu()
            continue

        if p == '1':
            exploit.auth_bypass(url)
        elif p == '2':
            exploit.default_creds(url)
        elif p == '3':
            sid = tanya("ID siswa target", "1001")
            try:
                exploit.mass_assignment(url, int(sid))
            except ValueError:
                fail("ID harus angka")
        elif p == '4':
            sid = tanya("ID siswa target", "1001")
            try:
                exploit.amount_abuse(url, int(sid))
            except ValueError:
                fail("ID harus angka")
        elif p == '5':
            sid = tanya("ID siswa target", "1001")
            threads = tanya("Threads (kosongkan untuk auto)", "")
            try:
                t = int(threads) if threads else None
                exploit.race_condition(url, int(sid), threads=t)
            except ValueError:
                fail("Input harus angka")
        elif p == '6':
            exploit.sensitive_dump(url)
        elif p == '7':
            sid = tanya("ID siswa demo", "1001")
            try:
                exploit.full_chain(url, int(sid), label=f"target {url}")
            except ValueError:
                fail("ID harus angka")
        else:
            warn("Pilihan invalid")

        tunggu()


# ============================================================================
# MENU 4: DEMO MODE — Side by side v0 vs v1
# ============================================================================

def menu_demo():
    if not core.scope().data.get("authorized"):
        bersih()
        header("DEMO MODE", "🎬")
        fail("AUTHORIZATION belum diberikan!")
        tunggu()
        return

    targets = core.scope().list_targets()
    if len(targets) < 1:
        bersih()
        warn("Butuh minimal 1 target di scope (idealnya 2: v0 dan v1).")
        tunggu()
        return

    bersih()
    header("DEMO MODE — Comparison v0 (vuln) vs v1 (secure)", "🎬")

    print(f"\n  {W.B}Target di scope:{W.R}")
    for i, t in enumerate(targets, 1):
        print(f"    [{i}] {t['url']}  ({t.get('label', '')})")

    print()
    p_v0 = tanya("Nomor target VULNERABLE (v0)")
    try:
        v0_url = targets[int(p_v0) - 1]['url']
    except (ValueError, IndexError):
        fail("Pilihan invalid")
        tunggu()
        return

    p_v1 = tanya("Nomor target SECURE (v1) — kosongkan jika tidak ada", "")
    v1_url = ""
    if p_v1:
        try:
            v1_url = targets[int(p_v1) - 1]['url']
        except (ValueError, IndexError):
            pass

    sid = tanya("ID siswa demo", "1001")
    try:
        sid = int(sid)
    except ValueError:
        fail("ID harus angka")
        tunggu()
        return

    bersih()
    header("DEMO MODE — Eksekusi", "🎬")
    print(f"  Vulnerable (v0): {W.RD}{v0_url}{W.R}")
    print(f"  Secure     (v1): {W.GR}{v1_url or '(tidak ada — skip v1)'}{W.R}")
    print()
    if not konfirmasi("Mulai full attack chain?"):
        return

    # v0
    print()
    line("═", color=W.RD)
    print(f"  {W.RD}{W.B}▶ SERANGAN PADA VERSI VULNERABLE (v0){W.R}")
    line("═", color=W.RD)
    r_v0 = exploit.full_chain(v0_url, sid, label="v0 (vulnerable)")

    # v1
    if v1_url:
        tunggu("Tekan Enter untuk lanjut demo proteksi di v1...")
        print()
        line("═", color=W.GR)
        print(f"  {W.GR}{W.B}▶ SERANGAN IDENTIK PADA VERSI SECURE (v1){W.R}")
        line("═", color=W.GR)
        r_v1 = exploit.full_chain(v1_url, sid, label="v1 (secure)")

        # Comparison
        print()
        line("═", color=W.WH)
        print(f"  {W.B}KOMPARASI HASIL{W.R}")
        line("═", color=W.WH)
        print(f"  v0 (vulnerable): {W.RD}{r_v0['success_count']}/{r_v0['total']}{W.R} attack berhasil  → {r_v0['verdict']}")
        print(f"  v1 (secure)    : {W.GR}{r_v1['success_count']}/{r_v1['total']}{W.R} attack berhasil  → {r_v1['verdict']}")
        line("═", color=W.WH)

        core.evidence().event("demo_comparison",
                              v0_url=v0_url, v0_result=r_v0,
                              v1_url=v1_url, v1_result=r_v1)

    tunggu()


# ============================================================================
# MENU 5: EVIDENCE
# ============================================================================

def menu_evidence():
    bersih()
    header("EVIDENCE — Run History", "📂")

    runs = core.evidence().list_runs()
    if not runs:
        warn("Belum ada run sebelumnya.")
        tunggu()
        return

    current = core.scope().data.get("run_id", "")
    print()
    line("─", width=68)
    print(f"  {W.B}{'#':<3}{'Run ID':<22}{'Path':<40}{W.R}")
    line("─", width=68)
    for i, r in enumerate(runs[:20], 1):
        marker = f" {W.GR}← AKTIF{W.R}" if r == current else ""
        print(f"  {i:<3}{r:<22}evidence/{r}/{marker}")
    line("─", width=68)

    print()
    info("File yang ada per run:")
    print(f"  {W.D}log.jsonl  — semua HTTP request/response & event (hash-chained){W.R}")
    print(f"  {W.D}report.md  — ringkasan (kalau di-generate){W.R}")
    print()
    info(f"Untuk audit: buka folder evidence/<run_id>/")
    print()
    print(f"  {W.CY}[v]{W.R} Verifikasi hash chain run aktif (deteksi tamper)")
    print(f"  {W.CY}[Enter]{W.R} kembali")
    p = tanya("Pilih")
    if p.lower() == 'v':
        print()
        info("Memverifikasi log.jsonl run aktif...")
        ok_chain, broken_at = core.evidence().verify_chain()
        if ok_chain:
            ok("Hash chain VALID — log tidak diubah.")
        else:
            fail(f"Hash chain RUSAK pada baris {broken_at}.")
            warn("File evidence telah dimodifikasi setelah ditulis.")
    tunggu()


# ============================================================================
# MENU 6: KNOWLEDGE BASE
# ============================================================================

def menu_kb():
    while True:
        bersih()
        header("KNOWLEDGE BASE — Config Files", "⚙️")

        kb = core.kb()
        n_cats = len(kb.endpoints.get("categories", {}))
        n_fps = len(kb.endpoints.get("tech_fingerprints", {}))
        n_payload_keys = len(kb.payloads)

        print(f"""
  {W.B}data/endpoints.json :{W.R} {n_cats} kategori, {n_fps} tech fingerprints
  {W.B}data/payloads.json  :{W.R} {n_payload_keys} payload sets

  {W.D}Tambahkan kandidat endpoint / payload baru di file JSON tsb.{W.R}
  {W.D}TIDAK perlu ubah kode Python untuk extend.{W.R}

  {W.CY}[1]{W.R} Lihat kategori endpoint
  {W.CY}[2]{W.R} Lihat payload sets
  {W.CY}[3]{W.R} Reload knowledge base (apply edit JSON)
  {W.CY}[4]{W.R} Lihat path file (untuk edit eksternal)
  {W.RD}[0]{W.R} Kembali
""")

        p = tanya("Pilih")
        if p == '0' or not p:
            return
        elif p == '1':
            print()
            for cat_name, cat_def in kb.endpoints.get("categories", {}).items():
                cands = cat_def.get("candidates", [])
                verb = cat_def.get("verb", "?")
                print(f"  {W.CY}{cat_name:25s}{W.R} {verb:6s} {len(cands)} kandidat")
            tunggu()
        elif p == '2':
            print()
            for key, val in kb.payloads.items():
                if key.startswith("_"):
                    continue
                if isinstance(val, list):
                    print(f"  {W.CY}{key:35s}{W.R} {len(val)} item")
                elif isinstance(val, dict):
                    n = len(val.get("templates", [])) if "templates" in val else len(val)
                    print(f"  {W.CY}{key:35s}{W.R} {n} item (dict)")
            tunggu()
        elif p == '3':
            kb.load()
            ok("Knowledge base reloaded.")
            # Clear resolver cache karena endpoint mungkin berubah
            core.resolver().clear_cache()
            tunggu()
        elif p == '4':
            print()
            info(f"endpoints: {core.ENDPOINTS_FILE}")
            info(f"payloads : {core.PAYLOADS_FILE}")
            info(f"scope    : {core.SCOPE_FILE}")
            tunggu()


# ============================================================================
# MAIN LOOP
# ============================================================================

def main():
    # Windows: enable colors + UTF-8
    if os.name == 'nt':
        os.system('color')
        os.system('chcp 65001 >nul 2>&1')
        try:
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
            sys.stdin.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass

    _setup_logging()
    core.init()
    logging.info("Cashless Security Tester v6.0 started")

    try:
        # Pilih mode di awal
        mode = pick_mode()

        while True:
            if mode == 'simple':
                from . import simple
                result = simple.run_simple_mode()
                if result == 'exit':
                    break
                elif result == 'switch_pro':
                    mode = 'pro'
                    continue
            else:
                # Mode profesional
                banner(core.scope().summary())
                choice = tanya("Pilih menu")

                if choice == '0' or not choice:
                    print(f"\n  {W.GR}Selesai. Evidence tersimpan di evidence/{core.scope().data['run_id']}/{W.R}\n")
                    break
                elif choice == '1':
                    menu_authorization()
                elif choice == '2':
                    menu_recon()
                elif choice == '3':
                    menu_exploit()
                elif choice == '4':
                    from . import card
                    card.menu_card()
                elif choice == '5':
                    menu_destruction()
                elif choice == '6':
                    menu_demo()
                elif choice == '7':
                    menu_evidence()
                elif choice == '8':
                    menu_kb()
                elif choice == '9':
                    mode = 'simple'
                elif choice in ('10', 'n', 'N'):
                    menu_network()
                else:
                    fail(f"Pilihan invalid: '{choice}'")
                    tunggu()

    except KeyboardInterrupt:
        print(f"\n\n  {W.GR}Keluar (Ctrl+C). Evidence tetap tersimpan.{W.R}\n")
    except Exception as e:
        print(f"\n{W.RD}[FATAL] {e}{W.R}")
        logging.exception("Fatal error")
        tunggu("Tekan Enter untuk keluar...")


if __name__ == "__main__":
    main()
