# -*- coding: utf-8 -*-
"""
core.py — Inti toolkit. Lima sub-sistem dalam satu modul:

  1. KB         — Load knowledge base (endpoints.json, payloads.json)
  2. Scope      — Authorization gate (target harus ada di scope.json)
  3. HttpClient — Wrapper requests dengan rate-limit, retry, timeout, evidence
  4. Resolver   — Resolve endpoint kategori → URL aktual (config-driven)
  5. Evidence   — Simpan request/response untuk audit trail

Semua exploit/recon JALANKAN melalui modul ini agar konsisten:
  - Setiap request dibatasi rate
  - Setiap target dicek scope dulu (refuse jika tidak authorized)
  - Setiap interaksi disimpan ke evidence/<run_id>/log.jsonl
"""

import json
import logging
import os
import re
import threading
import time
from datetime import datetime
from urllib.parse import urlparse

try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    requests = None
    RequestException = Exception

logger = logging.getLogger(__name__)

# ============================================================================
# PATHS
# ============================================================================

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(PKG_DIR, "data")
ENDPOINTS_FILE = os.path.join(DATA_DIR, "endpoints.json")
PAYLOADS_FILE  = os.path.join(DATA_DIR, "payloads.json")
SCOPE_FILE     = os.path.join(DATA_DIR, "scope.json")


# ============================================================================
# 1. KB — KNOWLEDGE BASE
# ============================================================================

class KB:
    """Load endpoints.json & payloads.json. Reload-able tanpa restart aplikasi."""

    def __init__(self):
        self.endpoints = {}
        self.payloads = {}
        self.load()

    def load(self):
        try:
            with open(ENDPOINTS_FILE, 'r', encoding='utf-8') as f:
                self.endpoints = json.load(f)
        except FileNotFoundError:
            logger.error(f"endpoints.json tidak ditemukan di {ENDPOINTS_FILE}")
            self.endpoints = {"categories": {}, "tech_fingerprints": {}}
        except json.JSONDecodeError as e:
            logger.error(f"endpoints.json invalid JSON: {e}")
            self.endpoints = {"categories": {}, "tech_fingerprints": {}}

        try:
            with open(PAYLOADS_FILE, 'r', encoding='utf-8') as f:
                self.payloads = json.load(f)
        except FileNotFoundError:
            logger.error(f"payloads.json tidak ditemukan di {PAYLOADS_FILE}")
            self.payloads = {}
        except json.JSONDecodeError as e:
            logger.error(f"payloads.json invalid JSON: {e}")
            self.payloads = {}

    def category(self, name):
        """Ambil definisi kategori endpoint. Return dict atau None."""
        return self.endpoints.get("categories", {}).get(name)

    def fingerprints(self):
        return self.endpoints.get("tech_fingerprints", {})

    def payload(self, key):
        """Ambil payload list/dict by key (e.g. 'sql_injection_login')."""
        return self.payloads.get(key)


# ============================================================================
# 2. SCOPE — AUTHORIZATION GATE
# ============================================================================

class Scope:
    """
    Daftar target yang authorized (legal). Setiap exploit cek di sini dulu.
    Format scope.json:
    {
      "run_id": "...",
      "authorized": true,
      "consent_text": "...",
      "consent_timestamp": "...",
      "targets": [
        {"url": "...", "label": "...", "added_at": "...", "tags": [...]}
      ]
    }
    """

    def __init__(self):
        self.data = {
            "run_id": "",
            "authorized": False,
            "consent_text": "",
            "consent_timestamp": "",
            "targets": [],
        }
        self._load()

    def _load(self):
        if not os.path.exists(SCOPE_FILE):
            os.makedirs(DATA_DIR, exist_ok=True)
            self.data["run_id"] = self._gen_run_id()
            self._save()
            return
        try:
            with open(SCOPE_FILE, 'r', encoding='utf-8') as f:
                self.data = json.load(f)
        except Exception as e:
            logger.warning(f"Cannot load scope: {e}")

    def _save(self):
        try:
            with open(SCOPE_FILE, 'w', encoding='utf-8') as f:
                json.dump(self.data, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"Cannot save scope: {e}")

    def _gen_run_id(self):
        return datetime.now().strftime("%Y%m%d_%H%M%S")

    def new_run(self):
        """Buat run_id baru. Reset evidence directory."""
        self.data["run_id"] = self._gen_run_id()
        self._save()
        return self.data["run_id"]

    def grant(self, consent_text):
        """Catat persetujuan legal dari user."""
        self.data["authorized"] = True
        self.data["consent_text"] = consent_text
        self.data["consent_timestamp"] = datetime.now().isoformat()
        if not self.data["run_id"]:
            self.data["run_id"] = self._gen_run_id()
        self._save()

    def revoke(self):
        self.data["authorized"] = False
        self._save()

    def add_target(self, url, label="", tags=None):
        """Tambah target ke scope. URL akan dinormalisasi."""
        url = self._normalize(url)
        if not url:
            return False
        for t in self.data["targets"]:
            if t["url"] == url:
                return False
        self.data["targets"].append({
            "url": url,
            "label": label or url,
            "added_at": datetime.now().isoformat(),
            "tags": tags or [],
        })
        self._save()
        return True

    def remove_target(self, url):
        url = self._normalize(url)
        before = len(self.data["targets"])
        self.data["targets"] = [t for t in self.data["targets"] if t["url"] != url]
        if len(self.data["targets"]) < before:
            self._save()
            return True
        return False

    def list_targets(self):
        return list(self.data["targets"])

    def is_in_scope(self, url):
        """Cek apakah URL boleh di-attack. Match by host:port."""
        if not self.data.get("authorized"):
            return False
        try:
            target_host = urlparse(self._normalize(url)).netloc
        except Exception:
            return False
        for t in self.data["targets"]:
            try:
                authorized_host = urlparse(t["url"]).netloc
                if target_host == authorized_host:
                    return True
            except Exception:
                pass
        return False

    @staticmethod
    def _normalize(url):
        if not url:
            return ""
        url = url.strip().rstrip('/')
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        return url

    def summary(self):
        return {
            "authorized": self.data.get("authorized", False),
            "targets": len(self.data.get("targets", [])),
            "run_id": self.data.get("run_id", "-"),
        }


# ============================================================================
# 3. HTTP CLIENT — Rate-limited, scope-aware, evidence-logging
# ============================================================================

class HttpClient:
    """
    Wrapper HTTP dengan disiplin pentester:
    - Cek scope sebelum request (refuse if not in scope)
    - Rate limit (default 5 req/detik per host) untuk hindari DoS accidentally
    - Timeout konsisten
    - Evidence logging (semua request/response disimpan)
    """

    def __init__(self, scope, evidence, default_timeout=5,
                 rate_limit_per_sec=50):
        self.scope = scope
        self.evidence = evidence
        self.timeout = default_timeout
        self.rate = rate_limit_per_sec
        self._last_call = {}      # host -> last timestamp
        self._lock = threading.Lock()
        self._enforce_scope = True   # Bisa di-disable utk recon (passive)
        self.auth = None             # AuthContext, di-set oleh init()
        self._auth_default = True    # Auto-inject auth kecuali kwargs eksplisit no_auth=True

    def set_enforce_scope(self, enforce):
        """Untuk recon: kadang perlu probe sebelum target masuk scope."""
        self._enforce_scope = enforce

    def set_auth(self, auth_context):
        self.auth = auth_context

    def _wait_rate_limit(self, host):
        """Block sampai jeda rate limit terpenuhi."""
        with self._lock:
            now = time.time()
            last = self._last_call.get(host, 0)
            min_gap = 1.0 / self.rate if self.rate > 0 else 0
            wait = (last + min_gap) - now
            if wait > 0:
                time.sleep(wait)
            self._last_call[host] = time.time()

    def request(self, method, url, **kwargs):
        """
        Lakukan HTTP request.
        Special kwargs:
          no_auth=True   → skip auto-inject auth (utk login probe sendiri)
        Return: requests.Response atau None (error).
        """
        if requests is None:
            logger.error("Library 'requests' tidak terinstall.")
            return None

        no_auth = kwargs.pop("no_auth", False)

        # Scope check
        if self._enforce_scope and not self.scope.is_in_scope(url):
            logger.warning(f"Request DITOLAK (out of scope): {url}")
            self.evidence.log({
                "type": "scope_block",
                "method": method,
                "url": url,
            })
            return None

        # Auto-inject auth (kalau ada)
        if (not no_auth) and self._auth_default and self.auth is not None \
                and self.auth.is_authenticated():
            kwargs = self.auth.inject(kwargs)

        # Rate limit per host
        try:
            host = urlparse(url).netloc or "unknown"
        except Exception:
            host = "unknown"
        self._wait_rate_limit(host)

        kwargs.setdefault('timeout', self.timeout)

        # Execute
        ts_start = time.time()
        response = None
        error = None
        try:
            response = requests.request(method, url, **kwargs)
        except RequestException as e:
            error = str(e)
            logger.debug(f"HTTP {method} {url}: {error}")
        elapsed = time.time() - ts_start

        # Log evidence (mask Authorization header + sensitive body fields)
        safe_headers = dict(kwargs.get('headers', {}))
        if "Authorization" in safe_headers:
            v = safe_headers["Authorization"]
            safe_headers["Authorization"] = (v[:16] + "...[masked]") if len(v) > 16 else "[masked]"
        # Cookies header juga di-mask kalau ada
        for hk in list(safe_headers.keys()):
            if hk.lower() in ("cookie", "x-api-key", "x-auth-token"):
                safe_headers[hk] = "[masked]"
        evidence_entry = {
            "type": "http",
            "method": method,
            "url": url,
            "request_body": _mask_secrets(kwargs.get('json') or kwargs.get('data')),
            "request_headers": safe_headers,
            "elapsed_ms": int(elapsed * 1000),
            "auth_used": (self.auth is not None and self.auth.is_authenticated() and not no_auth),
        }
        if response is not None:
            evidence_entry["status"] = response.status_code
            evidence_entry["response_headers"] = dict(response.headers)
            # Response body juga bisa berisi token / password reset URL → mask
            evidence_entry["response_body"] = _mask_response_body(response.text[:2000])
        else:
            evidence_entry["error"] = error
        self.evidence.log(evidence_entry)

        return response

    def get(self, url, **kwargs):
        return self.request('GET', url, **kwargs)

    def post(self, url, **kwargs):
        return self.request('POST', url, **kwargs)


# ============================================================================
# 3b. AUTH CONTEXT — Persistent token/cookie store + auto-inject
# ============================================================================

class AuthContext:
    """
    State autentikasi yang di-share antar attack chain.
    Mendukung:
      - Token Bearer (JWT/opaque)
      - Cookie session
      - Custom header (X-API-Key, X-Auth-Token, dll)

    Auto-inject ke setiap HttpClient.request() yang punya enable_auth=True.
    """

    def __init__(self):
        self.token = ""           # raw token string
        self.scheme = "Bearer"    # Bearer | Basic | Custom
        self.header_name = "Authorization"
        self.cookies = {}         # dict cookie store
        self.username = ""        # last successful login username
        self.role = ""            # extracted role (admin/student/...)
        self.source = ""          # 'manual' | 'default_creds' | 'sqli_bypass' | 'test_account'
        self.login_url_used = ""  # URL login yg sukses

    def is_authenticated(self):
        return bool(self.token) or bool(self.cookies)

    def set_manual(self, token, scheme="Bearer", header="Authorization"):
        """User paste token manual."""
        self.token = (token or "").strip()
        self.scheme = scheme
        self.header_name = header
        self.source = "manual"
        return bool(self.token)

    def set_from_response(self, response, source="login", username=""):
        """Ekstrak token & cookie dari response login."""
        if response is None:
            return False
        # Cookie
        for k, v in (response.cookies or {}).items():
            self.cookies[k] = v
        # Token dari body
        try:
            data = response.json()
        except Exception:
            data = {}
        token_paths = ["token", "access_token", "accessToken", "jwt",
                       "data.token", "data.access_token", "auth.token"]
        for p in token_paths:
            v = extract_path(data, p) if p else None
            if v and isinstance(v, str):
                self.token = v
                self.scheme = "Bearer"
                self.header_name = "Authorization"
                break
        # Role
        role_paths = ["user.role", "role", "data.user.role", "data.role"]
        for p in role_paths:
            v = extract_path(data, p) if p else None
            if v:
                self.role = str(v)
                break
        if self.token or self.cookies:
            self.source = source
            self.username = username
            return True
        return False

    def inject(self, kwargs):
        """Inject auth headers/cookies ke kwargs (modify in-place safe)."""
        if not self.is_authenticated():
            return kwargs
        kwargs = dict(kwargs)  # shallow copy
        headers = dict(kwargs.get("headers") or {})
        if self.token and self.header_name not in headers:
            headers[self.header_name] = (
                f"{self.scheme} {self.token}" if self.scheme else self.token
            )
        if headers:
            kwargs["headers"] = headers
        if self.cookies:
            existing = kwargs.get("cookies") or {}
            merged = dict(self.cookies)
            if isinstance(existing, dict):
                merged.update(existing)
            kwargs["cookies"] = merged
        return kwargs

    def clear(self):
        self.token = ""
        self.cookies = {}
        self.username = ""
        self.role = ""
        self.source = ""

    def summary(self):
        if not self.is_authenticated():
            return "(not authenticated)"
        token_preview = (self.token[:24] + "...") if len(self.token) > 24 else self.token
        parts = []
        if self.token:
            parts.append(f"{self.scheme} {token_preview}")
        if self.cookies:
            parts.append(f"{len(self.cookies)} cookie(s)")
        meta = []
        if self.username:
            meta.append(f"as {self.username}")
        if self.role:
            meta.append(f"role={self.role}")
        if self.source:
            meta.append(f"via {self.source}")
        suffix = (" [" + ", ".join(meta) + "]") if meta else ""
        return " + ".join(parts) + suffix


# ============================================================================
# 3c. WAF DETECTOR — Klasifikasi response untuk verdict 4-tier
# ============================================================================

class WAFDetector:
    """
    Klasifikasi response HTTP untuk verdict yang akurat:
      APP_VULNERABLE  — payload eksekusi (200 + indikasi sukses)
      APP_SAFE        — server tolak dengan respons aplikasi normal (400/422)
      WAF_BLOCKED     — diblokir oleh WAF/CDN sebelum sampai ke app
      RATE_LIMITED    — 429/503 dengan Retry-After
      INCONCLUSIVE    — timeout/no response/ambiguous
    """

    # Default signatures (override dari payloads.json key 'waf_signatures' kalau ada)
    DEFAULT_SIGNATURES = {
        "cloudflare": [
            "cf-ray", "cf-cache-status", "cloudflare",
            "attention required", "ray id"
        ],
        "aws_waf": [
            "x-amzn-requestid", "awselb", "aws-waf",
            "request blocked", "x-amz-cf-id"
        ],
        "imperva": [
            "incap_ses", "visid_incap", "x-iinfo", "incapsula"
        ],
        "akamai": [
            "akamai-x", "x-akamai", "akamaighost", "reference #"
        ],
        "f5_bigip": [
            "x-waf-event-info", "ts0", "bigipserver", "the requested url was rejected"
        ],
        "modsecurity": [
            "mod_security", "modsecurity", "not acceptable", "blocked by mod_security"
        ],
        "sucuri": [
            "x-sucuri-id", "x-sucuri-cache", "sucuri website firewall"
        ],
    }

    def __init__(self, kb=None):
        self.kb = kb
        self._cached_signatures = None

    def signatures(self):
        if self._cached_signatures is None:
            sigs = None
            if self.kb is not None:
                sigs = self.kb.payload("waf_signatures")
            if not isinstance(sigs, dict):
                sigs = self.DEFAULT_SIGNATURES
            # Normalize: semua lowercase
            self._cached_signatures = {
                name: [str(s).lower() for s in patterns]
                for name, patterns in sigs.items()
            }
        return self._cached_signatures

    def detect_waf(self, response):
        """Return nama WAF (string) atau None."""
        if response is None:
            return None
        try:
            headers_blob = " ".join(
                f"{k}: {v}" for k, v in response.headers.items()
            ).lower()
        except Exception:
            headers_blob = ""
        try:
            body_blob = (response.text or "")[:2048].lower()
        except Exception:
            body_blob = ""
        haystack = headers_blob + " " + body_blob
        for waf, patterns in self.signatures().items():
            for p in patterns:
                if p and p in haystack:
                    return waf
        return None

    def classify(self, response, expect_success=False):
        """
        Klasifikasi response. Return tuple (verdict, detail).
        verdict: 'APP_VULNERABLE' | 'APP_SAFE' | 'WAF_BLOCKED'
                 | 'RATE_LIMITED' | 'INCONCLUSIVE'
        detail : string penjelasan singkat
        """
        if response is None:
            return ("INCONCLUSIVE", "no response (timeout/connection error)")

        waf = self.detect_waf(response)
        sc = response.status_code

        # Rate limited
        if sc == 429 or "retry-after" in {k.lower() for k in response.headers.keys()}:
            return ("RATE_LIMITED",
                    f"HTTP {sc}, Retry-After={response.headers.get('Retry-After', '?')}")

        # WAF block
        if waf and sc in (403, 406, 503, 451, 418):
            return ("WAF_BLOCKED", f"detected: {waf} (HTTP {sc})")

        # Sukses dari sisi aplikasi (untuk attack: ini "VULNERABLE")
        if 200 <= sc < 300 and expect_success:
            return ("APP_VULNERABLE", f"HTTP {sc} — payload accepted")

        # Aplikasi tolak input (bukan WAF)
        if 400 <= sc < 500 and not waf:
            return ("APP_SAFE", f"HTTP {sc} — application rejected")

        # 5xx tanpa WAF — error server, mungkin payload triggered something
        if 500 <= sc < 600:
            if expect_success:
                # 500 setelah payload SQL bisa indikasi DB error → VULNERABLE
                body_lower = (response.text or "").lower()[:512]
                if any(s in body_lower for s in
                       ["sql syntax", "sqlite", "mysql", "postgres",
                        "ora-", "mongodb", "syntax error"]):
                    return ("APP_VULNERABLE",
                            f"HTTP {sc} — DB error leak in response")
            return ("INCONCLUSIVE", f"HTTP {sc} — server error")

        # Default
        return ("INCONCLUSIVE", f"HTTP {sc}")


# ============================================================================
# 4. RESOLVER — Endpoint resolution (config-driven)
# ============================================================================

class Resolver:
    """
    Resolve kategori endpoint (mis. 'login') ke URL aktual di server target,
    dengan cara mencoba kandidat dari endpoints.json secara berurutan.

    Hasil di-cache per (base_url, category) agar tidak retry tiap exploit.
    """

    def __init__(self, kb, http):
        self.kb = kb
        self.http = http
        self._cache = {}     # (base_url, category) -> {"path": str, "url": str}
        self._test_ids = None  # Discovered/known student IDs untuk probe path {id}

    def _get_test_ids(self, base_url):
        """Dapatkan list ID siswa untuk probe path dengan {id}.
        Coba list_students dulu (live), fallback ke payloads.test_student_ids."""
        if self._test_ids is not None:
            return self._test_ids

        ids = []
        # Coba ambil ID nyata dari /api/students
        cat_ls = self.kb.category("list_students")
        if cat_ls:
            for cand in cat_ls.get("candidates", []):
                path = cand if isinstance(cand, str) else cand.get("path", "")
                if not path:
                    continue
                r = self.http.request("GET", base_url + path)
                if r is None or r.status_code != 200:
                    continue
                try:
                    data = r.json()
                    arr = data if isinstance(data, list) else None
                    if arr is None and isinstance(data, dict):
                        for k in ("data", "students", "items", "results"):
                            if isinstance(data.get(k), list):
                                arr = data[k]
                                break
                    if arr:
                        for item in arr[:5]:
                            sid = item.get("id") if isinstance(item, dict) else None
                            if sid is not None:
                                ids.append(sid)
                        break
                except (ValueError, AttributeError):
                    pass

        # Fallback: ID umum dari payloads.json
        if not ids:
            ids = self.kb.payload("test_student_ids") or [1, 1001]

        self._test_ids = ids
        return ids

    def resolve(self, base_url, category, probe_data=None):
        """
        Cari kandidat path yang aktif untuk kategori di base_url.
        Untuk path dengan {id}, dicoba dengan beberapa ID kandidat.
        Override per-target dari scope.json di-cek dulu.
        Return: dict {"path": ..., "url": ..., "verb": ...} atau None.
        """
        base_url = base_url.rstrip('/')
        cache_key = (base_url, category)
        if cache_key in self._cache:
            return self._cache[cache_key]

        cat = self.kb.category(category)
        if not cat:
            logger.warning(f"Kategori '{category}' tidak ada di endpoints.json")
            return None

        verb = cat.get("verb", "GET")

        # === USER OVERRIDE (dari scope.json) cek dulu ===
        try:
            from . import core as _core_mod  # avoid circular at module load
            scope_obj = _core_mod.scope() if _core_mod._scope else None
            if scope_obj is not None:
                for t in scope_obj.list_targets():
                    if t.get("url", "").rstrip('/') == base_url:
                        overrides = t.get("path_overrides") or {}
                        if category in overrides:
                            path = overrides[category]
                            result = {
                                "path": path,
                                "url": base_url + path,
                                "verb": verb,
                                "category": category,
                                "discovery_status": "override",
                                "discovery_id": None,
                            }
                            self._cache[cache_key] = result
                            logger.info(f"Resolved {category} via OVERRIDE → {path}")
                            return result
                        break
        except Exception as e:
            logger.debug(f"override lookup error: {e}")

        candidates = cat.get("candidates", [])

        # Build list of test IDs jika path mengandung {id}
        test_ids = None

        for candidate in candidates:
            if isinstance(candidate, dict):
                path = candidate.get("path", "")
            else:
                path = candidate

            if not path:
                continue

            # Untuk path dengan {id}, coba beberapa ID
            if "{id}" in path:
                if test_ids is None:
                    test_ids = self._get_test_ids(base_url)
                ids_to_try = test_ids
            else:
                ids_to_try = [None]

            best_status = None
            best_id = None
            for tid in ids_to_try:
                test_path = path.replace("{id}", str(tid)) if tid is not None else path
                url = base_url + test_path

                kwargs = {}
                if verb == "POST":
                    body = probe_data or cat.get("body_template")
                    if body:
                        kwargs['json'] = self._substitute_dict(body, {
                            "user": "test", "pass": "test",
                            "id": tid if tid is not None else 1,
                            "amount": 0,
                        })

                r = self.http.request(verb, url, **kwargs)
                if r is None:
                    continue

                # 200 = konfirmasi endpoint hidup dengan data valid
                # 400/401/403/500 = endpoint exist tapi butuh auth/bad input
                # 404 = path tidak ada
                if r.status_code != 404:
                    if r.status_code == 200:
                        # Best case: endpoint live + ID valid
                        result = {
                            "path": path, "url": base_url + path, "verb": verb,
                            "category": category,
                            "discovery_status": r.status_code,
                            "discovery_id": tid,
                        }
                        self._cache[cache_key] = result
                        logger.info(f"Resolved {category} → {path} (HTTP 200, id={tid})")
                        return result
                    if best_status is None:
                        best_status = r.status_code
                        best_id = tid

            # Kalau ada path yang merespon (non-404) tapi bukan 200, simpan sebagai best-effort
            if best_status is not None:
                result = {
                    "path": path, "url": base_url + path, "verb": verb,
                    "category": category,
                    "discovery_status": best_status,
                    "discovery_id": best_id,
                }
                self._cache[cache_key] = result
                logger.info(f"Resolved {category} → {path} (HTTP {best_status})")
                return result

        # Tidak ditemukan
        self._cache[cache_key] = None
        return None

    def clear_cache(self, base_url=None):
        if base_url is None:
            self._cache.clear()
        else:
            self._cache = {k: v for k, v in self._cache.items()
                           if k[0] != base_url.rstrip('/')}

    @staticmethod
    def _substitute_dict(d, vars_):
        """Substitute {key} placeholder dalam dict values."""
        out = {}
        for k, v in d.items():
            if isinstance(v, str):
                for var, val in vars_.items():
                    v = v.replace("{" + var + "}", str(val))
                out[k] = v
            else:
                out[k] = v
        return out


# ============================================================================
# Helper: ekstrak nilai dari JSON pakai dot notation (data.user.role)
# ============================================================================

def extract_path(data, path):
    """Ekstrak nilai dari nested dict. path='data.balance' -> data['data']['balance']."""
    if not path:
        return data
    cur = data
    for key in path.split('.'):
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return None
    return cur


def extract_first(data, paths):
    """Coba beberapa path, kembalikan nilai pertama yang ditemukan."""
    if not isinstance(data, dict):
        return None
    for p in paths:
        v = extract_path(data, p)
        if v is not None:
            return v
    return None


# ============================================================================
# Helper: mask secrets (password, token) di body request/response sebelum log
# ============================================================================

# Field yang dianggap sensitive — value akan diganti "[masked]" di evidence log.
_SENSITIVE_FIELDS = {
    "password", "passwd", "pass", "pwd", "secret",
    "token", "access_token", "refresh_token", "id_token", "jwt",
    "api_key", "apikey", "x_api_key",
    "session", "session_id", "sessid", "cookie",
    "otp", "pin", "auth", "authorization",
    "private_key", "client_secret",
}


def _mask_secrets(obj, depth=0):
    """Walk dict/list dan ganti nilai field sensitif dengan placeholder.
    Tidak mutate objek asli."""
    if depth > 6:
        return obj
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower().replace("-", "_")
            if kl in _SENSITIVE_FIELDS:
                if isinstance(v, str) and v:
                    out[k] = f"[masked:{len(v)}c]"
                else:
                    out[k] = "[masked]"
            else:
                out[k] = _mask_secrets(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_mask_secrets(x, depth + 1) for x in obj]
    return obj


_TOKEN_PATTERNS = [
    re.compile(r'("(?:access_token|token|jwt|password|secret)"\s*:\s*")([^"]{3,})(")', re.I),
]


def _mask_response_body(text):
    """Mask token-like values di body response sebelum disimpan ke log."""
    if not text:
        return text
    out = text
    try:
        for pat in _TOKEN_PATTERNS:
            out = pat.sub(lambda m: f'{m.group(1)}[masked:{len(m.group(2))}c]{m.group(3)}', out)
    except Exception:
        return text
    return out


# ============================================================================
# 5. EVIDENCE — Audit trail
# ============================================================================

class Evidence:
    """
    Simpan setiap request/response & event ke evidence/<run_id>/log.jsonl.
    Format JSONL agar mudah di-parse oleh tool audit.

    Hash chain: setiap entry punya field "_prev" (hash entry sebelumnya) dan
    "_hash" (hash entry ini). Kalau seseorang edit entry lama, hash chain
    akan break — bisa diverifikasi via `verify_chain()`.
    """

    def __init__(self, run_id):
        self.run_id = run_id
        self.dir = os.path.join("evidence", run_id)
        os.makedirs(self.dir, exist_ok=True)
        self.log_file = os.path.join(self.dir, "log.jsonl")
        self._lock = threading.Lock()
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self):
        """Baca hash entry terakhir (untuk continuation kalau run lanjutan)."""
        if not os.path.exists(self.log_file):
            return "GENESIS"
        try:
            with open(self.log_file, 'rb') as f:
                # Baca dari belakang untuk efisiensi pada file besar
                f.seek(0, 2)
                size = f.tell()
                back = min(size, 4096)
                f.seek(size - back)
                tail = f.read().decode('utf-8', errors='replace')
            for ln in reversed(tail.strip().splitlines()):
                if not ln.strip():
                    continue
                try:
                    obj = json.loads(ln)
                    h = obj.get("_hash")
                    if h:
                        return h
                except Exception:
                    continue
        except Exception:
            pass
        return "GENESIS"

    def _hash(self, payload_str, prev):
        import hashlib
        h = hashlib.sha256()
        h.update(prev.encode('utf-8'))
        h.update(b"|")
        h.update(payload_str.encode('utf-8'))
        return h.hexdigest()[:32]  # 128-bit cukup untuk tamper-evidence

    def log(self, entry):
        """Append entry ke log.jsonl dengan hash chain."""
        entry["timestamp"] = datetime.now().isoformat()
        try:
            with self._lock:
                # Hitung hash dari payload deterministik
                payload_str = json.dumps(entry, ensure_ascii=False, default=str,
                                         sort_keys=True)
                entry["_prev"] = self._last_hash
                entry["_hash"] = self._hash(payload_str, self._last_hash)
                self._last_hash = entry["_hash"]
                with open(self.log_file, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        except Exception as e:
            logger.error(f"Cannot write evidence: {e}")

    def event(self, kind, **data):
        """Log event non-HTTP (mis. 'attack_start', 'verdict')."""
        self.log({"type": kind, **data})

    def verify_chain(self):
        """Verifikasi hash chain log.jsonl. Return (ok: bool, broken_at: int|None)."""
        if not os.path.exists(self.log_file):
            return True, None
        prev = "GENESIS"
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                for idx, ln in enumerate(f, 1):
                    ln = ln.strip()
                    if not ln:
                        continue
                    try:
                        obj = json.loads(ln)
                    except Exception:
                        return False, idx
                    expected_prev = prev
                    actual_prev = obj.get("_prev")
                    saved_hash = obj.get("_hash")
                    if not saved_hash or actual_prev != expected_prev:
                        return False, idx
                    payload = {k: v for k, v in obj.items() if k != "_hash"}
                    payload.pop("_prev", None)
                    payload["_prev"] = actual_prev  # restore for hash recompute
                    payload_str = json.dumps(payload, ensure_ascii=False,
                                             default=str, sort_keys=True)
                    # Recompute: same algorithm as log()
                    # Note: original hash dihitung TANPA "_prev" & "_hash" di payload
                    payload_for_hash = {k: v for k, v in obj.items()
                                        if k not in ("_prev", "_hash")}
                    payload_for_hash_str = json.dumps(payload_for_hash,
                                                     ensure_ascii=False,
                                                     default=str, sort_keys=True)
                    computed = self._hash(payload_for_hash_str, actual_prev)
                    if computed != saved_hash:
                        return False, idx
                    prev = saved_hash
        except Exception as e:
            logger.error(f"verify_chain error: {e}")
            return False, -1
        return True, None

    def report(self, summary):
        """Tulis report ringkas (Markdown) di akhir run."""
        path = os.path.join(self.dir, "report.md")
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(summary)
            logger.info(f"Report saved: {path}")
            return path
        except Exception as e:
            logger.error(f"Cannot write report: {e}")
            return None

    def list_runs(self):
        """List semua run sebelumnya."""
        if not os.path.exists("evidence"):
            return []
        return sorted(os.listdir("evidence"), reverse=True)


# ============================================================================
# Singletons (di-init oleh __main__)
# ============================================================================

_kb = None
_scope = None
_evidence = None
_http = None
_resolver = None
_auth = None
_waf = None


def init():
    """Initialize semua singleton. Panggil sekali di awal aplikasi."""
    global _kb, _scope, _evidence, _http, _resolver, _auth, _waf
    _kb = KB()
    _scope = Scope()
    if not _scope.data.get("run_id"):
        _scope.new_run()
    _evidence = Evidence(_scope.data["run_id"])
    _auth = AuthContext()
    _waf = WAFDetector(_kb)
    _http = HttpClient(_scope, _evidence)
    _http.set_auth(_auth)
    _resolver = Resolver(_kb, _http)
    return _kb, _scope, _evidence, _http, _resolver


def kb():       return _kb
def scope():    return _scope
def evidence(): return _evidence
def http():     return _http
def resolver(): return _resolver
def auth():     return _auth
def waf():      return _waf
