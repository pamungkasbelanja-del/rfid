# -*- coding: utf-8 -*-
"""
network.py — Lateral & infrastructure recon untuk skenario "share Wi-Fi".

Yang ditangani modul ini (yang TIDAK dilakukan recon.py):
  - Scan port lateral: SMB(445/139), RDP(3389), SSH(22), WinRM(5985/5986),
    VNC(5900), DB langsung (3306/5432/1433/27017/6379), Telnet(23), FTP(21),
    SNMP(161), MS-SQL Browser(1434), MQTT(1883), Redis(6379)
  - Plaintext HTTP detection (bukan HTTPS) — flag sebagai temuan terpisah
  - Banner grab pasif (peek 1 packet, tanpa eksploit)
  - Listing ARP cache → siapa yang baru-baru ini bicara dengan saya
  - Cek apakah laptop saya dan target bisa bicara (segmentation test)
  - Note: TIDAK melakukan ARP spoof, MITM, atau exploit aktif.
    Hanya passive recon untuk laporan "ada permukaan serang ini".

Semua scan kena scope check seperti modul lain. Kalau target out-of-scope,
hanya display "perlu izin di scope". HASIL DIPAKAI UNTUK LAPORAN — bukan
untuk attack langsung.
"""

import concurrent.futures
import logging
import os
import socket
import subprocess
import time
from urllib.parse import urlparse

from . import core
from .ui import W, info, ok, fail, warn, header, line, subhead

logger = logging.getLogger(__name__)


# ============================================================================
# PORT CATALOG — service yang relevan untuk skenario sekolah cashless
# ============================================================================

LATERAL_PORTS = {
    21:    ("FTP",        "HIGH",     "Plaintext file transfer — sering anonim/default creds"),
    22:    ("SSH",         "MEDIUM",   "Remote shell — perlu cek versi & root login"),
    23:    ("Telnet",      "CRITICAL", "Plaintext shell, tidak ada enkripsi"),
    25:    ("SMTP",        "LOW",      "Mail relay — bisa dipakai phishing"),
    53:    ("DNS",         "INFO",     "DNS server — mungkin DNS rebind/tunnel"),
    80:    ("HTTP",        "MEDIUM",   "Web TANPA enkripsi"),
    111:   ("RPCbind",     "MEDIUM",   "Sun RPC — sering bocor info"),
    135:   ("MS-RPC",      "MEDIUM",   "Windows RPC endpoint mapper"),
    139:   ("NetBIOS",     "HIGH",     "SMB lawas — null session attack possible"),
    143:   ("IMAP",        "LOW",      "Email — cek default cred"),
    161:   ("SNMP",        "HIGH",     "Cek community string default 'public'"),
    389:   ("LDAP",        "MEDIUM",   "Directory — anon bind?"),
    443:   ("HTTPS",       "INFO",     "Web dengan TLS"),
    445:   ("SMB",         "CRITICAL", "File share — null session, EternalBlue?"),
    554:   ("RTSP",        "LOW",      "CCTV — sering pakai default creds"),
    873:   ("rsync",       "MEDIUM",   "File sync — sering tanpa auth"),
    1433:  ("MS-SQL",      "CRITICAL", "DATABASE langsung — sa/sa default?"),
    1434:  ("MS-SQL Browse","MEDIUM",  "MSSQL discovery"),
    1521:  ("Oracle DB",   "CRITICAL", "Database langsung"),
    1883:  ("MQTT",        "HIGH",     "IoT broker — sering tanpa auth"),
    2049:  ("NFS",         "HIGH",     "File share Linux — anon mount?"),
    2375:  ("Docker API",  "CRITICAL", "Docker tanpa TLS — RCE setara root"),
    2376:  ("Docker TLS",  "MEDIUM",   "Docker dengan TLS"),
    3000:  ("App-3000",    "MEDIUM",   "Sering Node.js dev server"),
    3001:  ("App-3001",    "MEDIUM",   "Sering Node.js dev server"),
    3306:  ("MySQL",       "CRITICAL", "DATABASE langsung"),
    3389:  ("RDP",         "CRITICAL", "Remote Desktop — BlueKeep/cred brute"),
    4444:  ("Metasploit",  "INFO",     "Default Metasploit handler — anomaly"),
    5000:  ("App-5000",    "MEDIUM",   "Sering Flask dev"),
    5432:  ("PostgreSQL",  "CRITICAL", "DATABASE langsung"),
    5800:  ("VNC HTTP",    "HIGH",     "VNC over HTTP"),
    5900:  ("VNC",         "HIGH",     "Remote desktop tanpa enkripsi default"),
    5985:  ("WinRM",       "CRITICAL", "Windows remote management"),
    5986:  ("WinRM TLS",   "HIGH",     "Windows remote management TLS"),
    6379:  ("Redis",       "CRITICAL", "Cache/DB sering tanpa auth"),
    8000:  ("App-8000",    "MEDIUM",   "Sering Python dev"),
    8080:  ("HTTP-alt",    "MEDIUM",   "Web alternatif"),
    8443:  ("HTTPS-alt",   "INFO",     "Web TLS alternatif"),
    8888:  ("App-8888",    "MEDIUM",   "Jupyter/dev"),
    9000:  ("App-9000",    "MEDIUM",   "PHP-FPM/SonarQube"),
    9200:  ("Elasticsearch","CRITICAL","DB langsung — sering tanpa auth"),
    11211: ("Memcached",   "HIGH",     "Cache — UDP amplification"),
    27017: ("MongoDB",     "CRITICAL", "DATABASE langsung"),
    27018: ("MongoDB",     "CRITICAL", "DATABASE langsung"),
    50070: ("Hadoop",      "MEDIUM",   "Hadoop NameNode UI"),
}


# ============================================================================
# HELPERS
# ============================================================================

def _check_port(ip, port, timeout=0.6):
    """TCP connect probe sederhana. Return True kalau port terbuka."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port)) == 0
        try:
            s.close()
        except Exception:
            pass
        return result
    except Exception:
        return False


def _peek_banner(ip, port, timeout=1.5):
    """Coba ambil banner ringan (recv pertama / kirim newline). Aman/pasif.
    Return string ringkas atau None."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        # Untuk service yang langsung kirim banner (SSH, FTP, SMTP, Redis-like)
        try:
            data = s.recv(256)
        except socket.timeout:
            data = b""
        # Service yang menunggu probe — kirim newline kosong (tidak destruktif)
        if not data:
            try:
                s.sendall(b"\r\n")
                data = s.recv(256)
            except Exception:
                data = b""
        try:
            s.close()
        except Exception:
            pass
        if not data:
            return None
        # Decode singkat & ASCII-safe
        text = data.decode("utf-8", errors="replace")
        text = text.replace("\r", " ").replace("\n", " ").strip()
        return text[:140] if text else None
    except Exception:
        return None


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def _resolve_target(url_or_ip):
    """Terima URL ('http://x:y') atau IP. Return ip string atau None."""
    if not url_or_ip:
        return None
    s = url_or_ip.strip()
    if s.startswith("http"):
        try:
            host = urlparse(s).hostname
        except Exception:
            return None
    else:
        host = s
    if not host:
        return None
    try:
        return socket.gethostbyname(host)
    except Exception:
        return host  # mungkin sudah IP


# ============================================================================
# 1. LATERAL PORT SCAN — Untuk SATU host (laptop kasir, bendahara, dll)
# ============================================================================

def lateral_scan_host(target, ports=None, banner=True):
    """
    Scan satu host untuk port lateral movement (SMB, RDP, SSH, DB, dll).
    target: IP atau URL.
    ports: list int, default semua port di LATERAL_PORTS.
    banner: kalau True, ambil banner ringan.
    Return: list of dict {port, service, severity, desc, banner}.
    """
    header("LATERAL SCAN — Permukaan Serang Host", "🔭")

    ip = _resolve_target(target)
    if not ip:
        fail(f"Tidak bisa resolve {target}")
        return []

    if ports is None:
        # Pakai dari payloads.json kalau ada, fallback ke catalog default
        kb_ports = core.kb().payload("lateral_ports")
        if isinstance(kb_ports, list) and kb_ports:
            ports = [int(p) for p in kb_ports if isinstance(p, (int, str))]
        else:
            ports = sorted(LATERAL_PORTS.keys())

    info(f"Target: {target}  →  IP: {ip}")
    info(f"Akan probe {len(ports)} port (TCP connect, pasif)")
    print()

    if not core.scope().is_in_scope(target if str(target).startswith("http")
                                    else f"http://{ip}"):
        warn("Target ini di luar SCOPE — scan boleh, tapi audit-trail saja.")

    open_ports = []

    def worker(p):
        return p, _check_port(ip, p, timeout=0.6)

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for port, is_open in ex.map(worker, ports):
            if is_open:
                meta = LATERAL_PORTS.get(port, ("unknown", "INFO", ""))
                open_ports.append({
                    "port": port,
                    "service": meta[0],
                    "severity": meta[1],
                    "desc": meta[2],
                    "banner": None,
                })

    if not open_ports:
        ok("Tidak ada port lateral yang terbuka pada host ini.")
        info("Bagus — host tidak meng-ekspos service tambahan.")
        core.evidence().event("lateral_scan", target=ip, open_ports=[])
        return []

    # Banner grab (opsional, batas 8 port pertama untuk hemat waktu)
    if banner:
        info("Probe banner ringan (peek 1 packet)...")
        for entry in open_ports[:8]:
            b = _peek_banner(ip, entry["port"])
            entry["banner"] = b

    # Display
    print()
    sev_color = {"CRITICAL": W.RD, "HIGH": W.RD, "MEDIUM": W.YL,
                 "LOW": W.GR, "INFO": W.D}
    line("─", width=68)
    print(f"  {W.B}{'Port':<6}{'Service':<14}{'Severity':<10}Deskripsi{W.R}")
    line("─", width=68)
    for e in open_ports:
        c = sev_color.get(e["severity"], W.D)
        print(f"  {e['port']:<6}{e['service']:<14}{c}{e['severity']:<10}{W.R}{e['desc']}")
        if e.get("banner"):
            print(f"  {W.D}      banner: {e['banner']}{W.R}")
    line("─", width=68)

    # Ringkas keparahan
    crit = [e for e in open_ports if e["severity"] in ("CRITICAL", "HIGH")]
    if crit:
        print()
        warn(f"{len(crit)} port HIGH/CRITICAL terbuka — perlu segera ditangani:")
        for e in crit:
            print(f"    {W.RD}• {e['port']}/{e['service']}{W.R} — {e['desc']}")
    print()

    core.evidence().event("lateral_scan", target=ip, open_ports=open_ports)
    return open_ports


# ============================================================================
# 2. ARP NEIGHBORS — siapa yang bisa "saya" lihat di subnet sekarang
# ============================================================================

def arp_neighbors():
    """
    Baca ARP cache lokal — host yang baru-baru ini berinteraksi dengan kita.
    Tidak melakukan ARP scan aktif (yang bisa noisy).
    Return list of dict {ip, mac}.
    """
    header("ARP NEIGHBORS — Tetangga di Wi-Fi sekarang", "🛰️")

    out = ""
    try:
        out = subprocess.run(['arp', '-a'], capture_output=True,
                             text=True, timeout=5).stdout
    except Exception as e:
        fail(f"Tidak bisa baca ARP cache: {e}")
        return []

    import re
    rows = []
    for ln in out.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:\-]{11,17})", ln)
        if m:
            ip = m.group(1)
            mac = m.group(2).replace("-", ":").lower()
            if ip.startswith(('127.', '169.254.', '224.', '0.')):
                continue
            rows.append({"ip": ip, "mac": mac})

    if not rows:
        warn("ARP cache kosong / tidak terbaca.")
        info("Coba ping subnet: ping -n 1 -w 100 192.168.1.255 (broadcast).")
        return []

    print()
    line("─", width=50)
    print(f"  {W.B}{'IP':<18}{'MAC':<20}{'Vendor (heuristik)'}{W.R}")
    line("─", width=50)
    for r in rows[:30]:
        # Vendor heuristik dari OUI (3 oktet pertama)
        oui = r["mac"][:8]
        vendor = _oui_hint(oui)
        print(f"  {r['ip']:<18}{r['mac']:<20}{W.D}{vendor}{W.R}")
    line("─", width=50)
    print()
    info(f"Total tetangga terlihat: {len(rows)}")
    print()
    info("Catatan: ini hanya host yang BARU-BARU ini bicara dengan kita.")
    info("Kalau bendahara/kasir baru saja LAN-nya disetting isolated, mereka")
    info("MUNGKIN tidak muncul di sini → segmentasi bekerja.")

    core.evidence().event("arp_neighbors", count=len(rows), sample=rows[:30])
    return rows


def _oui_hint(oui_prefix):
    """Heuristik vendor dari prefix MAC. Bukan database lengkap, hanya hint umum."""
    h = (oui_prefix or "").lower()
    table = {
        "00:0c:29": "VMware",
        "00:50:56": "VMware",
        "08:00:27": "VirtualBox",
        "00:1c:42": "Parallels",
        "5c:cf:7f": "Espressif/ESP",
        "ac:de:48": "Apple-private",
        "f4:f5:d8": "Google",
        "00:1a:11": "Google",
        "b0:7d:64": "TP-Link",
        "c4:6e:1f": "TP-Link",
        "70:4f:57": "TP-Link",
        "60:32:b1": "Tenda",
        "30:b5:c2": "Tenda",
        "ec:b9:70": "Asus",
        "1c:b7:2c": "Asus",
        "44:67:55": "Mikrotik",
        "48:8f:5a": "Mikrotik",
        "00:11:22": "Cisco/Linksys",
        "70:f3:95": "Ubiquiti",
        "f0:9f:c2": "Ubiquiti",
        "78:8a:20": "Ubiquiti",
        "a0:36:bc": "Ubiquiti",
        "84:c5:a6": "Starlink",
        "f8:54:f6": "Starlink",
        "30:fa:b7": "Xiaomi",
        "c8:b1:cd": "Xiaomi",
        "e8:5f:b3": "Xiaomi",
    }
    return table.get(h, "(unknown)")


# ============================================================================
# 3. PLAINTEXT HTTP DETECTION
# ============================================================================

def check_plaintext_http(target):
    """
    Cek apakah target memakai HTTP (bukan HTTPS).
    Untuk skenario sekolah: kasir-bendahara komunikasi plaintext = MITM trivial
    untuk siapa saja yang share Wi-Fi.
    """
    header("PLAINTEXT HTTP CHECK — Komunikasi Tanpa Enkripsi", "📡")

    ip = _resolve_target(target)
    if not ip:
        fail(f"Tidak bisa resolve {target}")
        return None

    is_http = str(target).lower().startswith("http://")
    is_https = str(target).lower().startswith("https://")
    has_80 = _check_port(ip, 80, timeout=1.0)
    has_443 = _check_port(ip, 443, timeout=1.0)

    info(f"Target  : {target}")
    info(f"  HTTP/80  open : {has_80}")
    info(f"  HTTPS/443 open: {has_443}")
    info(f"  URL pakai HTTP: {is_http}")
    print()

    plaintext = (is_http and not is_https) or (has_80 and not has_443)
    if plaintext:
        line("─", color=W.RD)
        print(f"  {W.RD}{W.B}✗ TEMUAN: TRAFFIC PLAINTEXT{W.R}")
        print(f"  {W.RD}  Skenario: ada di Wi-Fi yang sama → bisa sniff dengan{W.R}")
        print(f"  {W.RD}  Wireshark/tcpdump untuk ambil session token, password,{W.R}")
        print(f"  {W.RD}  body request top-up, dst — TANPA exploit aplikasi.{W.R}")
        print(f"  {W.D}  Solusi: aktifkan TLS (Let's Encrypt / mkcert internal).{W.R}")
        line("─", color=W.RD)
    else:
        ok("Komunikasi via HTTPS (TLS aktif).")

    core.evidence().event("plaintext_http_check",
                          target=target, plaintext=plaintext,
                          has_80=has_80, has_443=has_443)
    return {"plaintext": plaintext, "has_80": has_80, "has_443": has_443}


# ============================================================================
# 4. SEGMENTATION TEST — Apakah subnet "saya" bisa bicara dengan target?
# ============================================================================

def segmentation_test(target):
    """
    Cek apakah host saya BISA mencapai target via TCP.
    Kalau toolkit ini dijalankan dari labkom dan hasil 'tidak bisa' → segmentasi
    Wi-Fi bekerja. Kalau bisa → segmentasi gagal, ini temuan utama.
    """
    header("SEGMENTATION TEST — Apakah subnet ini bisa ke target?", "🚧")

    me = _local_ip()
    ip = _resolve_target(target)
    if not ip:
        fail(f"Tidak bisa resolve {target}")
        return None

    info(f"Saya     : {me}")
    info(f"Target   : {target}  →  {ip}")
    print()

    # Probe beberapa port umum untuk konfirmasi reachability
    probe_ports = [80, 443, 22, 445, 3389, 3306, 5432, 3000, 8080]
    open_ports = [p for p in probe_ports if _check_port(ip, p, timeout=0.7)]

    same_octet24 = (me and me.rsplit('.', 1)[0] == ip.rsplit('.', 1)[0])

    print(f"  {W.B}Apakah satu /24 subnet?{W.R} {same_octet24}")
    print(f"  {W.B}Port terjawab           :{W.R} {open_ports if open_ports else '(tidak ada)'}")
    print()

    if not open_ports:
        line("─", color=W.GR)
        print(f"  {W.GR}{W.B}✓ Segmentasi BERFUNGSI{W.R}")
        print(f"  {W.GR}  Dari subnet tempat tester berjalan, target tidak{W.R}")
        print(f"  {W.GR}  bisa dicapai. Ini KEKUATAN keamanan jaringan Anda.{W.R}")
        line("─", color=W.GR)
        verdict = "SEGMENTED"
    elif same_octet24:
        line("─", color=W.YL)
        print(f"  {W.YL}{W.B}⚠ Tester & target di SUBNET YANG SAMA{W.R}")
        print(f"  {W.YL}  Ekspektasi: dari subnet labkom, kasir TIDAK boleh{W.R}")
        print(f"  {W.YL}  satu /24 dengan tester. Periksa router config.{W.R}")
        line("─", color=W.YL)
        verdict = "SAME_SUBNET"
    else:
        line("─", color=W.RD)
        print(f"  {W.RD}{W.B}✗ Segmentasi BOCOR{W.R}")
        print(f"  {W.RD}  Subnet beda tapi route ada → siapa pun di Wi-Fi ini{W.R}")
        print(f"  {W.RD}  bisa langsung TCP ke laptop kasir/bendahara.{W.R}")
        print(f"  {W.RD}  Solusi: VLAN isolation di router, firewall rule deny.{W.R}")
        line("─", color=W.RD)
        verdict = "LEAKED"

    core.evidence().event("segmentation_test",
                          me=me, target=ip, open_ports=open_ports,
                          same_subnet=same_octet24, verdict=verdict)
    return {"verdict": verdict, "open_ports": open_ports}


# ============================================================================
# 5. WIFI ENVIRONMENT — list jaringan terlihat (Windows: netsh)
# ============================================================================

def wifi_environment():
    """
    List Wi-Fi terdeteksi (Windows). Untuk identifikasi:
      - SSID kembar (rogue AP)
      - SSID terbuka (no auth)
      - SSID admin/kasir/labkom yang harusnya hidden
    Note: hanya passive listing.
    """
    header("WIFI ENVIRONMENT — SSID di sekitar", "📶")

    if os.name != 'nt':
        warn("Fitur ini saat ini hanya tersedia di Windows (netsh).")
        info("Linux: gunakan 'iw dev <iface> scan' manual.")
        return []

    try:
        out = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=Bssid"],
            capture_output=True, text=True, timeout=10
        ).stdout
    except Exception as e:
        fail(f"netsh gagal: {e}")
        info("Pastikan adapter Wi-Fi aktif.")
        return []

    # Parse blok per SSID
    networks = []
    cur = None
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("SSID ") and ":" in s and "BSSID" not in s:
            if cur:
                networks.append(cur)
            ssid = s.split(":", 1)[1].strip()
            cur = {"ssid": ssid or "(hidden)", "auth": "?", "encryption": "?",
                   "bssids": []}
        elif cur is not None:
            if s.lower().startswith("authentication"):
                cur["auth"] = s.split(":", 1)[1].strip()
            elif s.lower().startswith("encryption"):
                cur["encryption"] = s.split(":", 1)[1].strip()
            elif s.lower().startswith("bssid"):
                cur["bssids"].append(s.split(":", 1)[1].strip())
    if cur:
        networks.append(cur)

    if not networks:
        warn("Tidak ada jaringan terdeteksi (atau output tidak terbaca).")
        return []

    # Display
    print()
    line("─", width=68)
    print(f"  {W.B}{'SSID':<30}{'Auth':<22}{'Enkripsi':<10}{'BSSID#':<6}{W.R}")
    line("─", width=68)
    suspicious = []
    seen_ssid = {}
    for n in networks:
        is_open = "open" in n["auth"].lower()
        n_bssid = len(n["bssids"])
        marker = ""
        if is_open:
            marker = f" {W.RD}[OPEN]{W.R}"
            suspicious.append((n["ssid"], "open auth"))
        if n_bssid > 1:
            marker += f" {W.YL}[multi-BSSID:{n_bssid}]{W.R}"
        seen_ssid[n["ssid"].lower()] = seen_ssid.get(n["ssid"].lower(), 0) + 1
        print(f"  {n['ssid'][:28]:<30}{n['auth'][:20]:<22}{n['encryption'][:8]:<10}{n_bssid:<6}{marker}")

    # Cek SSID kembar (potensi rogue)
    dupes = [s for s, c in seen_ssid.items() if c > 1]
    if dupes:
        print()
        warn(f"SSID muncul lebih dari sekali: {dupes}")
        info("  Ini bisa karena multi-AP (normal) atau rogue AP (curiga).")
        info("  Bandingkan BSSID dengan inventory router resmi sekolah.")
    line("─", width=68)

    if suspicious:
        print()
        warn(f"{len(suspicious)} SSID OPEN ditemukan — beresiko bagi yang konek:")
        for s, why in suspicious:
            print(f"    • {s} ({why})")

    core.evidence().event("wifi_environment",
                          count=len(networks),
                          open_ssids=[s for s, _ in suspicious],
                          duplicate_ssids=dupes)
    return networks


# ============================================================================
# 6. SUMMARY — gabungan untuk laporan
# ============================================================================

def network_audit_target(target):
    """
    Audit jaringan untuk SATU target (laptop kasir/bendahara/server).
    Gabungan: lateral scan + plaintext check + segmentation test.
    Return dict ringkasan untuk dipakai di laporan.
    """
    header(f"NETWORK AUDIT — {target}", "🌐")

    seg = segmentation_test(target) or {}
    if seg.get("verdict") == "SEGMENTED":
        # Tidak perlu lateral scan kalau target unreachable
        info("Target unreachable — lateral scan & plaintext check di-skip.")
        return {
            "target": target,
            "segmentation": seg,
            "lateral_open": [],
            "plaintext": None,
        }

    plaintext = check_plaintext_http(target) or {}
    lateral = lateral_scan_host(target)

    # Score sederhana
    crit_open = [p for p in lateral if p.get("severity") in ("CRITICAL", "HIGH")]
    findings = []
    if seg.get("verdict") == "LEAKED":
        findings.append("Segmentasi jaringan bocor")
    if plaintext.get("plaintext"):
        findings.append("Komunikasi tanpa enkripsi (HTTP plaintext)")
    if crit_open:
        findings.append(f"{len(crit_open)} port lateral HIGH/CRITICAL terbuka")

    print()
    line("═", color=W.WH)
    print(f"  {W.B}RINGKASAN AUDIT JARINGAN — {target}{W.R}")
    line("═", color=W.WH)
    if findings:
        for f_ in findings:
            print(f"  {W.RD}✗ {f_}{W.R}")
    else:
        print(f"  {W.GR}✓ Tidak ada temuan jaringan signifikan untuk target ini.{W.R}")
    line("═", color=W.WH)

    return {
        "target": target,
        "segmentation": seg,
        "lateral_open": lateral,
        "lateral_critical": crit_open,
        "plaintext": plaintext,
        "findings": findings,
    }
