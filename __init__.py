# -*- coding: utf-8 -*-
"""
RFID Cashless Security Tester v6.0 — Professional Edition
============================================================
Config-driven, scope-controlled, evidence-based pentest toolkit
untuk sistem cashless sekolah di lingkungan terkendali (legal).

6 modul Python:
  __init__   : package init
  __main__   : entry point + authorization gate + menu
  ui         : terminal output (warna, banner, prompt)
  core       : HTTP client, scope, payload lib, endpoint resolver, evidence
  recon      : discovery (config-driven dari data/endpoints.json)
  exploit    : attack engine (config-driven)

Knowledge base (TIDAK perlu ubah kode untuk extend):
  data/endpoints.json   : kandidat endpoint per kategori + tech fingerprints
  data/payloads.json    : pustaka payload SQLi, default creds, dll
  data/scope.json       : authorized targets (auto-managed oleh tool)

Evidence trail: setiap request/response disimpan ke evidence/<run_id>/
Untuk audit, compliance, dan bukti legal.

Jalankan: python -m rfid_toolkit
"""

__version__ = "6.0.0"
__author__  = "Jeffri"
