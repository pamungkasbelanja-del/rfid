# -*- coding: utf-8 -*-
"""
ui.py — Terminal output helpers (warna, pesan, banner, prompt).
Pendek & konsisten. Dipakai oleh semua modul.
"""

import os
import sys

# Ensure UTF-8 output on Windows even when called as a module
# (so unicode chars seperti ═ ─ ✓ ✗ tidak crash)
if os.name == 'nt':
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass


# ============================================================================
# WARNA ANSI
# ============================================================================

class W:
    R  = "\033[0m"      # Reset
    B  = "\033[1m"      # Bold
    D  = "\033[2m"      # Dim
    RD = "\033[91m"     # Red
    GR = "\033[92m"     # Green
    YL = "\033[93m"     # Yellow
    BL = "\033[94m"     # Blue
    MG = "\033[95m"     # Magenta
    CY = "\033[96m"     # Cyan
    WH = "\033[97m"     # White


# ============================================================================
# OUTPUT HELPERS
# ============================================================================

def info(msg):
    print(f"  {W.CY}[i]{W.R} {msg}")


def ok(msg):
    print(f"  {W.GR}[✓]{W.R} {msg}")


def fail(msg):
    print(f"  {W.RD}[✗]{W.R} {msg}")


def warn(msg):
    print(f"  {W.YL}[!]{W.R} {msg}")


def line(char="─", color=None, width=68):
    text = char * width
    if color:
        print(f"  {color}{text}{W.R}")
    else:
        print(f"  {text}")


def header(title, icon=""):
    full = f"{icon} {title}" if icon else title
    print()
    line("═", color=W.CY)
    print(f"  {W.B}{W.CY}{full}{W.R}")
    line("═", color=W.CY)


def subhead(title):
    print(f"\n  {W.B}{W.YL}▸ {title}{W.R}")


# ============================================================================
# UTILITAS LAYAR
# ============================================================================

def bersih():
    os.system('cls' if os.name == 'nt' else 'clear')


def tunggu(pesan="Tekan Enter untuk lanjut..."):
    try:
        input(f"\n  {W.D}{pesan}{W.R}")
    except (KeyboardInterrupt, EOFError):
        pass


def tanya(prompt, default=""):
    if default:
        val = input(f"  {W.CY}{prompt} [{W.D}{default}{W.CY}]:{W.R} ").strip()
        return val if val else default
    return input(f"  {W.CY}{prompt}:{W.R} ").strip()


def konfirmasi(pesan="Lanjutkan?"):
    j = input(f"  {W.YL}{pesan} (y/n):{W.R} ").strip().lower()
    return j in ('y', 'ya', 'yes')


def konfirmasi_tegas(pesan, expected="YA SAYA SETUJU"):
    """Confirmation kuat — user harus ketik string persis. Untuk authorization gate."""
    print(f"\n  {W.YL}{pesan}{W.R}")
    print(f"  {W.D}Ketik persis: {W.B}{expected}{W.D} (case-sensitive){W.R}")
    j = input(f"  {W.CY}>{W.R} ").strip()
    return j == expected


# ============================================================================
# BANNER
# ============================================================================

def banner(scope_summary):
    """scope_summary: dict {targets:int, run_id:str, authorized:bool}"""
    bersih()
    auth_badge = (f"{W.GR}● AUTHORIZED{W.R}" if scope_summary.get('authorized')
                  else f"{W.RD}○ NOT AUTHORIZED{W.R}")
    targets_n = scope_summary.get('targets', 0)
    run_id = scope_summary.get('run_id', '-')

    print(f"""{W.CY}{W.B}
  ╔══════════════════════════════════════════════════════════════════╗
  ║      🛡️   CASHLESS SECURITY TESTER  v6.0 (Professional)         ║
  ║      Config-driven · Scope-controlled · Evidence-based          ║
  ╚══════════════════════════════════════════════════════════════════╝{W.R}

  {W.B}Status     :{W.R} {auth_badge}   {W.B}Run ID:{W.R} {W.D}{run_id}{W.R}
  {W.B}Scope      :{W.R} {W.GR}{targets_n}{W.R} target authorized
  {W.B}Knowledge  :{W.R} {W.D}data/endpoints.json · data/payloads.json{W.R}
  {W.B}Evidence   :{W.R} {W.D}evidence/{run_id}/{W.R}

{W.YL}  ──────────────────────────────────────────────────────────────────{W.R}

  {W.CY}[1]{W.R} {W.B}🔐 AUTHORIZATION{W.R}        {W.D}Manage scope & legal consent{W.R}
  {W.CY}[2]{W.R} {W.B}🎯 RECON{W.R}                {W.D}Scan, fingerprint, resolve endpoint{W.R}
  {W.CY}[3]{W.R} {W.B}💥 EXPLOIT (Server){W.R}     {W.D}Auth bypass, mass assign, race, dump{W.R}
  {W.CY}[4]{W.R} {W.B}💳 CARD ATTACK{W.R}          {W.D}Dump, edit saldo, clone, crack key (Mifare){W.R}
  {W.CY}[5]{W.R} {W.B}💣 DESTRUCTION{W.R}          {W.D}DoS, resource exhaustion, audit pollution{W.R}
  {W.CY}[6]{W.R} {W.B}🎬 DEMO MODE{W.R}            {W.D}Side-by-side v0 (vuln) vs v1 (secure){W.R}
  {W.CY}[7]{W.R} {W.B}📂 EVIDENCE{W.R}             {W.D}Lihat run history & evidence{W.R}
  {W.CY}[8]{W.R} {W.B}⚙️  KNOWLEDGE BASE{W.R}      {W.D}Lihat/reload endpoints.json + payloads.json{W.R}
  {W.CY}[10]{W.R} {W.B}🌐 NETWORK AUDIT{W.R}       {W.D}Lateral, segmentation, plaintext, Wi-Fi{W.R}

{W.YL}  ──────────────────────────────────────────────────────────────────{W.R}

  {W.CY}[9]{W.R} {W.D}Beralih ke Mode Sederhana (untuk non-IT){W.R}
  {W.RD}[0]{W.R} Keluar
""")
