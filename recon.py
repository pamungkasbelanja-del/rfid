# -*- coding: utf-8 -*-
"""
recon.py — Discovery & fingerprinting (semua config-driven dari endpoints.json).

Fungsi:
  scan_network()    : scan subnet untuk web server di port umum
  fingerprint()     : deteksi tech stack dari headers + body (pakai data/endpoints.json)
  resolve_all()     : resolve semua kategori endpoint untuk satu target
  list_students()   : ambil daftar siswa via kategori 'list_students'
  get_balance()     : ambil saldo siswa via kategori 'balance_get'

Semua HTTP melewati core.HttpClient → otomatis kena scope check & evidence log.
Untuk pre-scope discovery (sebelum target masuk authorized list),
pakai http.set_enforce_scope(False) sementara.
"""

import concurrent.futures
import logging
import os
import re
import socket
from urllib.parse import urljoin, urlparse

from . import core
from .ui import W, info, ok, fail, warn, header, line, subhead

logger = logging.getLogger(__name__)


# ============================================================================
# 1. NETWORK SCAN
# ============================================================================

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _check_host_port(ip, port, timeout=0.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port)) == 0
        s.close()
        return result
    except Exception:
        return False


def discover_subnets():
    """
    Cari subnet kandidat dari beberapa sumber:
      1. Local interfaces (semua, bukan cuma yg dipakai default route)
      2. Routing table (route print / ip route)
      3. ARP cache (host yang baru-baru ini berinteraksi)
    Return: list of dict {cidr, source, count_hosts}
    """
    import subprocess
    import re as _re

    subnets = {}  # cidr → meta

    def _add(cidr, source):
        if cidr in subnets:
            subnets[cidr]['sources'].add(source)
        else:
            subnets[cidr] = {'cidr': cidr, 'sources': {source}}

    # 1. Routing table (Windows: route print / Linux: ip route)
    try:
        if os.name == 'nt':
            out = subprocess.run(['route', 'print', '-4'],
                                  capture_output=True, text=True, timeout=5).stdout
            # Match destination/netmask in IPv4 route table section
            for ln in out.splitlines():
                m = _re.match(r'\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+', ln)
                if m:
                    dest, mask = m.group(1), m.group(2)
                    if dest in ('0.0.0.0', '255.255.255.255', '224.0.0.0'):
                        continue
                    if dest.startswith('127.') or dest.startswith('169.254.'):
                        continue
                    cidr = _ip_mask_to_cidr(dest, mask)
                    if cidr:
                        _add(cidr, 'routing')
        else:
            out = subprocess.run(['ip', '-4', 'route'],
                                  capture_output=True, text=True, timeout=5).stdout
            for ln in out.splitlines():
                m = _re.match(r'(\d+\.\d+\.\d+\.\d+/\d+)', ln)
                if m:
                    cidr = m.group(1)
                    if cidr.startswith('127.') or cidr.startswith('169.254.'):
                        continue
                    _add(cidr, 'routing')
    except Exception as e:
        logger.debug(f"routing discovery failed: {e}")

    # 2. Local interfaces (Windows: ipconfig / Linux: ip -4 addr)
    try:
        if os.name == 'nt':
            out = subprocess.run(['ipconfig'], capture_output=True,
                                  text=True, timeout=5).stdout
            ips = _re.findall(r'IPv4[^:]*:\s*(\d+\.\d+\.\d+\.\d+)', out)
            masks = _re.findall(r'(?:Subnet Mask|Mask Subnet)[^:]*:\s*(\d+\.\d+\.\d+\.\d+)', out)
            for ip, mask in zip(ips, masks):
                if ip.startswith(('127.', '169.254.')):
                    continue
                cidr = _ip_mask_to_cidr_from_host(ip, mask)
                if cidr:
                    _add(cidr, 'interface')
        else:
            out = subprocess.run(['ip', '-4', 'addr'], capture_output=True,
                                  text=True, timeout=5).stdout
            for m in _re.finditer(r'inet (\d+\.\d+\.\d+\.\d+/\d+)', out):
                cidr = m.group(1)
                if cidr.startswith(('127.', '169.254.')):
                    continue
                # Convert /XX dari host IP ke network IP
                cidr = _normalize_cidr(cidr)
                if cidr:
                    _add(cidr, 'interface')
    except Exception as e:
        logger.debug(f"interface discovery failed: {e}")

    # 3. ARP cache (host yang sudah pernah dilihat)
    try:
        out = subprocess.run(['arp', '-a'], capture_output=True,
                              text=True, timeout=5).stdout
        arp_ips = set()
        for ln in out.splitlines():
            m = _re.search(r'(\d+\.\d+\.\d+\.\d+)', ln)
            if m:
                ip = m.group(1)
                if not ip.startswith(('127.', '169.254.', '224.', '0.')):
                    arp_ips.add(ip)
        # Group by /24
        for ip in arp_ips:
            cidr = '.'.join(ip.split('.')[:3]) + '.0/24'
            _add(cidr, 'arp')
    except Exception as e:
        logger.debug(f"arp discovery failed: {e}")

    # Convert sources set to list for JSON serialization
    out = []
    for cidr, meta in sorted(subnets.items()):
        out.append({'cidr': cidr, 'sources': sorted(meta['sources'])})
    return out


def _ip_mask_to_cidr(network_ip, mask):
    """Convert (network_ip, mask_dotted) → CIDR like '192.168.1.0/24'."""
    try:
        bits = sum(bin(int(x)).count('1') for x in mask.split('.'))
        return f"{network_ip}/{bits}"
    except Exception:
        return None


def _ip_mask_to_cidr_from_host(host_ip, mask):
    """Convert host IP + dotted mask → CIDR (compute network IP)."""
    try:
        ip_int = sum(int(o) << (24 - 8*i) for i, o in enumerate(host_ip.split('.')))
        mask_int = sum(int(o) << (24 - 8*i) for i, o in enumerate(mask.split('.')))
        net_int = ip_int & mask_int
        net = '.'.join(str((net_int >> (24 - 8*i)) & 0xFF) for i in range(4))
        bits = bin(mask_int).count('1')
        return f"{net}/{bits}"
    except Exception:
        return None


def _normalize_cidr(host_cidr):
    """Normalize 'X.X.X.X/Y' from host to network address."""
    try:
        ip_part, bits = host_cidr.split('/')
        bits = int(bits)
        ip_int = sum(int(o) << (24 - 8*i) for i, o in enumerate(ip_part.split('.')))
        mask_int = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
        net_int = ip_int & mask_int
        net = '.'.join(str((net_int >> (24 - 8*i)) & 0xFF) for i in range(4))
        return f"{net}/{bits}"
    except Exception:
        return None


def _expand_cidr(cidr, max_hosts=512):
    """Expand CIDR ke list IP. Limit max_hosts untuk avoid scan kelebihan."""
    try:
        net_part, bits = cidr.split('/')
        bits = int(bits)
        if bits < 22:  # >1024 hosts → terlalu besar
            logger.warning(f"CIDR {cidr} terlalu besar (>{1<<(32-bits)} hosts), skip")
            return []
        n_hosts = (1 << (32 - bits)) - 2
        if n_hosts <= 0:
            return []
        if n_hosts > max_hosts:
            n_hosts = max_hosts
        ip_int = sum(int(o) << (24 - 8*i) for i, o in enumerate(net_part.split('.')))
        ips = []
        for i in range(1, n_hosts + 1):
            new_int = ip_int + i
            ip = '.'.join(str((new_int >> (24 - 8*j)) & 0xFF) for j in range(4))
            ips.append(ip)
        return ips
    except Exception as e:
        logger.debug(f"_expand_cidr({cidr}): {e}")
        return []


def scan_network(extra_subnets=None):
    """
    Scan jaringan untuk server web. Sekarang multi-subnet aware:
      - Auto-discover subnet dari interface/routing/ARP
      - User boleh kasih extra_subnets (list of CIDR)
      - Per subnet kena limit max 512 host (avoid scan terlalu besar)

    Port list dari payloads.json key 'common_ports'.
    """
    header("RECON 1/3 : SCAN JARINGAN (Multi-Subnet)", "🔍")

    local_ip = get_local_ip()
    if local_ip == "127.0.0.1":
        fail("Tidak bisa mendeteksi IP lokal.")
        return []

    info(f"IP laptop ini  : {local_ip}")

    # Auto-discover subnet
    subnets_meta = discover_subnets()
    info(f"Subnet kandidat: {len(subnets_meta)} ditemukan")
    print()
    for s in subnets_meta:
        srcs = ",".join(s['sources'])
        print(f"  • {s['cidr']:20s} (source: {srcs})")
    print()

    # Tambah extra subnets dari user
    candidate_cidrs = [s['cidr'] for s in subnets_meta]
    if extra_subnets:
        for cidr in extra_subnets:
            cidr_norm = _normalize_cidr(cidr) if '/' in cidr else None
            if cidr_norm and cidr_norm not in candidate_cidrs:
                candidate_cidrs.append(cidr_norm)
                info(f"User-supplied  : {cidr_norm}")

    if not candidate_cidrs:
        # Fallback: /24 dari local IP
        fallback = '.'.join(local_ip.split('.')[:3]) + '.0/24'
        candidate_cidrs = [fallback]
        warn(f"Tidak ada subnet terdeteksi, fallback ke {fallback}")

    # Build target list (IP, port)
    ports = core.kb().payload("common_ports") or [3000, 8080, 80]
    targets = []
    for cidr in candidate_cidrs:
        ips = _expand_cidr(cidr, max_hosts=254)
        for ip in ips:
            if ip == local_ip:
                continue
            for port in ports:
                targets.append((ip, port))

    if not targets:
        warn("Tidak ada IP target untuk di-scan.")
        return []

    info(f"Akan scan {len(targets)} (IP × port) — ~{len(targets)//200 + 1} detik dengan 100 thread")
    print()

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
        future_map = {ex.submit(_check_host_port, ip, p): (ip, p)
                      for ip, p in targets}
        for fut in concurrent.futures.as_completed(future_map):
            ip, p = future_map[fut]
            try:
                if fut.result():
                    found.append((ip, p))
            except Exception:
                pass

    if not found:
        warn("Tidak ada host:port yang merespon.")
        return []

    info(f"Ditemukan {len(found)} host:port. Verifikasi HTTP...")
    print()

    # Verifikasi HTTP — pakai http client (tapi disable scope check sementara)
    http = core.http()
    http.set_enforce_scope(False)
    web = []
    try:
        for ip, port in found[:50]:
            url = f"http://{ip}:{port}"
            r = http.get(url, timeout=2, no_auth=True)
            if r is None:
                continue
            text_lower = r.text.lower() if r.text else ""
            is_cashless = any(k in text_lower for k in
                              ['cashless', 'kasir', 'saldo', 'topup',
                               'card', 'siswa', 'students', 'balance'])
            marker = f"{W.GR}← KEMUNGKINAN CASHLESS{W.R}" if is_cashless else ""
            print(f"  • {url:35s}  HTTP {r.status_code}  {marker}")
            web.append({'url': url, 'ip': ip, 'port': port,
                        'is_cashless': is_cashless, 'status': r.status_code})
    finally:
        http.set_enforce_scope(True)

    print()
    cashless = [s for s in web if s['is_cashless']]
    if cashless:
        ok(f"{len(cashless)} server kemungkinan cashless terdeteksi")
    elif web:
        warn(f"{len(web)} web server ditemukan (belum tentu cashless)")
    return web


# ============================================================================
# 2. FINGERPRINT — Deteksi tech stack
# ============================================================================

def fingerprint(base_url):
    """
    Deteksi tech stack dari headers + body.
    Pattern dibaca dari endpoints.json (key: 'tech_fingerprints').
    """
    header("RECON 2/3 : FINGERPRINT TARGET", "🔬")
    info(f"Target: {base_url}")
    print()

    http = core.http()
    http.set_enforce_scope(False)
    try:
        r = http.get(base_url, timeout=5)
    finally:
        http.set_enforce_scope(True)

    if r is None:
        fail("Target tidak merespon.")
        return None

    info(f"HTTP {r.status_code}")
    headers = {k.lower(): v.lower() for k, v in r.headers.items()}
    body_lower = r.text.lower() if r.text else ""

    print(f"  {W.D}Server header  : {r.headers.get('Server', '-')}{W.R}")
    print(f"  {W.D}X-Powered-By   : {r.headers.get('X-Powered-By', '-')}{W.R}")
    print(f"  {W.D}Body length    : {len(r.text)} bytes{W.R}")
    print()

    # Match fingerprints
    matches = []
    fps = core.kb().fingerprints()
    for tech_name, sig in fps.items():
        # Skip metadata keys (mis. "_note") yang bukan dict signature
        if tech_name.startswith("_") or not isinstance(sig, dict):
            continue
        score = 0
        # Match headers
        for hkey, hval in sig.get("headers", {}).items():
            if hkey.lower() in headers and hval.lower() in headers[hkey.lower()]:
                score += 2
        # Match body
        for kw in sig.get("body_contains", []):
            if kw.lower() in body_lower:
                score += 1
        if score > 0:
            matches.append((tech_name, score))

    matches.sort(key=lambda x: -x[1])

    if matches:
        ok(f"Tech stack terdeteksi:")
        for tech, score in matches[:3]:
            print(f"    • {W.CY}{tech}{W.R} {W.D}(score: {score}){W.R}")
    else:
        warn("Tech stack tidak terdeteksi (custom/obfuscated)")

    # Log to evidence
    core.evidence().event("fingerprint",
                          target=base_url,
                          status=r.status_code,
                          matches=[m[0] for m in matches],
                          server=r.headers.get('Server', '-'),
                          powered_by=r.headers.get('X-Powered-By', '-'))

    return {
        'alive': True,
        'status_code': r.status_code,
        'tech_matches': matches,
        'server': r.headers.get('Server', '-'),
        'powered_by': r.headers.get('X-Powered-By', '-'),
    }


# ============================================================================
# 3. RESOLVE ENDPOINTS — Untuk semua kategori
# ============================================================================

def resolve_all(base_url):
    """
    Resolve setiap kategori di endpoints.json → URL aktual di target.
    Tidak hardcoded — berdasarkan kategori yang ada di KB.
    """
    header("RECON 3/3 : RESOLVE ENDPOINT", "🗺️")
    info(f"Target: {base_url}")
    print()

    kb = core.kb()
    resolver = core.resolver()
    http = core.http()
    categories = kb.endpoints.get("categories", {})

    if not categories:
        fail("Tidak ada kategori di endpoints.json")
        return {}

    # Recon biasa boleh probe sebelum target masuk scope (passive),
    # tapi log everything ke evidence
    http.set_enforce_scope(False)
    resolved = {}
    try:
        for cat_name in categories.keys():
            r = resolver.resolve(base_url, cat_name)
            if r:
                color = W.GR
                badge = "✓"
            else:
                color = W.D
                badge = "—"
            path_display = r['path'] if r else "(tidak ditemukan)"
            verb = r['verb'] if r else categories[cat_name].get("verb", "?")
            print(f"  {color}{badge} {cat_name:20s} {verb:5s} {path_display}{W.R}")
            resolved[cat_name] = r
    finally:
        http.set_enforce_scope(True)

    print()
    n_resolved = sum(1 for v in resolved.values() if v)
    n_total = len(categories)
    if n_resolved == 0:
        warn("Tidak ada endpoint umum yang terdeteksi.")
        print(f"  {W.D}→ Server pakai path custom. Tambahkan kandidat di data/endpoints.json{W.R}")
    else:
        ok(f"{n_resolved}/{n_total} kategori berhasil di-resolve")

    core.evidence().event("resolve_all",
                          target=base_url,
                          resolved={k: (v['path'] if v else None)
                                    for k, v in resolved.items()})
    return resolved


# ============================================================================
# 4. CRAWLER — Discover endpoint dari HTML/JS/Swagger
# ============================================================================

# Regex untuk ekstrak path dari HTML/JS
_PATH_REGEX = re.compile(
    r"""(['"])((?:/|api/|/api/)[a-zA-Z0-9_/.\-{}:]+)\1"""
)

_SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_LINK_HREF = re.compile(r'<(?:a|form|link)[^>]+(?:href|action)=["\']([^"\']+)["\']', re.I)
_FETCH_CALL = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*['"]([^'"]+)['"]""",
    re.I,
)

# Path yang sering ada di Swagger/OpenAPI/discovery
DISCOVERY_PROBE_PATHS = [
    "/openapi.json", "/swagger.json", "/swagger.yaml",
    "/api/openapi.json", "/api/swagger.json", "/api/docs",
    "/api/swagger", "/v1/swagger.json", "/v2/api-docs",
    "/.well-known/openapi", "/api-docs", "/docs/api",
]


def crawler_discover(base_url, max_js_files=10, max_pages=5):
    """
    Crawl halaman/JS untuk find URL pattern. Return list of unique paths.
    Tidak modify scope—hasil hanya display dan add ke endpoints.json kandidat
    secara di-memory (untuk run ini saja).
    """
    header("RECON 2.5 : CRAWLER DISCOVERY", "🕷️")
    info(f"Target: {base_url}")
    info("Akan parse HTML/JS + cek Swagger/OpenAPI endpoint")
    print()

    base_url = base_url.rstrip('/')
    http = core.http()
    http.set_enforce_scope(False)
    found_paths = set()
    try:
        # 1. Probe homepage
        r = http.get(base_url, timeout=5, no_auth=True)
        if r is None:
            warn("Homepage tidak respond")
            return []

        body = r.text or ""

        # Extract dari HTML
        for m in _LINK_HREF.finditer(body):
            href = m.group(1)
            if href.startswith('/') and not href.startswith('//'):
                found_paths.add(href.split('?')[0].split('#')[0])

        for m in _PATH_REGEX.finditer(body):
            p = m.group(2)
            if p.startswith('/'):
                found_paths.add(p.split('?')[0])
            elif p.startswith('api/'):
                found_paths.add('/' + p.split('?')[0])

        # 2. Probe JS files
        js_urls = []
        for m in _SCRIPT_SRC.finditer(body):
            src = m.group(1)
            if src.startswith('//'):
                src = "http:" + src
            elif src.startswith('/'):
                src = base_url + src
            elif not src.startswith('http'):
                src = base_url + '/' + src
            js_urls.append(src)

        info(f"HTML parsed → {len(found_paths)} path; {len(js_urls)} JS files")
        for js_url in js_urls[:max_js_files]:
            if not js_url.startswith(base_url):
                continue  # skip external CDN
            r2 = http.get(js_url, timeout=5, no_auth=True)
            if r2 is None or r2.status_code != 200:
                continue
            js_body = r2.text or ""
            for m in _PATH_REGEX.finditer(js_body):
                p = m.group(2)
                if p.startswith('/'):
                    found_paths.add(p.split('?')[0])
            for m in _FETCH_CALL.finditer(js_body):
                p = m.group(1)
                if p.startswith('/'):
                    found_paths.add(p.split('?')[0])

        # 3. Probe Swagger/OpenAPI
        info("Probe OpenAPI/Swagger endpoint...")
        api_spec = None
        for sp in DISCOVERY_PROBE_PATHS:
            r3 = http.get(base_url + sp, timeout=3, no_auth=True)
            if r3 is None or r3.status_code != 200:
                continue
            try:
                spec = r3.json()
                if isinstance(spec, dict) and ('paths' in spec or 'openapi' in spec or 'swagger' in spec):
                    api_spec = spec
                    ok(f"OpenAPI/Swagger ditemukan: {sp}")
                    paths_obj = spec.get('paths', {})
                    for path_str in paths_obj.keys():
                        found_paths.add(path_str)
                    break
            except Exception:
                pass

        # Filter: hanya path yg menarik (start with /api/ atau /auth/ atau /login dll)
        interesting = sorted(p for p in found_paths if any(
            kw in p.lower() for kw in
            ['/api/', '/auth/', '/login', '/user', '/student', '/balance',
             '/saldo', '/topup', '/debit', '/payment', '/admin', '/transac']
        ))
    finally:
        http.set_enforce_scope(True)

    print()
    if interesting:
        ok(f"{len(interesting)} path menarik ditemukan dari crawl")
        for p in interesting[:30]:
            print(f"  • {p}")
        if len(interesting) > 30:
            print(f"  • ... dan {len(interesting)-30} lagi")
    else:
        warn("Tidak ada path API yang ditemukan dari HTML/JS/Swagger")
        info("Tip: gunakan menu Set Path Override jika tahu path persisnya")

    core.evidence().event("crawler_discover", target=base_url,
                          paths_found=len(interesting),
                          paths_sample=interesting[:10])
    return interesting


# ============================================================================
# 5. HELPERS — Dipakai exploit
# ============================================================================
def get_balance(base_url, student_id):
    """Ambil saldo siswa via kategori 'balance_get'. Return int atau None."""
    resolver = core.resolver()
    http = core.http()
    cat = resolver.resolve(base_url, "balance_get")
    if not cat:
        return None

    url = (base_url.rstrip('/') + cat['path']).replace("{id}", str(student_id))
    r = http.get(url, timeout=5)
    if r is None or r.status_code != 200:
        return None

    try:
        data = r.json()
    except (ValueError, AttributeError):
        return None

    paths = core.kb().category("balance_get").get("extract_balance",
                                                  ["balance", "saldo", "amount"])
    val = core.extract_first(data, paths)
    if val is None:
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def list_students(base_url):
    """Ambil daftar siswa. Return list of dict atau []."""
    resolver = core.resolver()
    http = core.http()
    cat = resolver.resolve(base_url, "list_students")
    if not cat:
        return []

    url = base_url.rstrip('/') + cat['path']
    r = http.get(url, timeout=5)
    if r is None or r.status_code != 200:
        return []

    try:
        data = r.json()
    except (ValueError, AttributeError):
        return []

    if isinstance(data, list):
        return data

    paths = core.kb().category("list_students").get("extract_array",
                                                    ["data", "students", "items"])
    for p in paths:
        v = core.extract_path(data, p) if p else data
        if isinstance(v, list):
            return v
    return []


def print_students_table(students):
    if not students:
        warn("Daftar siswa kosong / tidak bisa diambil")
        return
    print()
    line("─", width=68)
    print(f"  {W.B}{'ID':<8}{'Nama':<25}{'Kartu':<15}{'Saldo':>15}{W.R}")
    line("─", width=68)
    for s in students[:20]:
        sid = str(s.get('id', '-'))
        name = str(s.get('name', s.get('nama', '-')))[:24]
        card = str(s.get('card_id', s.get('kartu', '-')))[:14]
        bal = s.get('balance', s.get('saldo', 0))
        try:
            bal_str = f"Rp {int(bal):,}"
        except (ValueError, TypeError):
            bal_str = str(bal)
        print(f"  {sid:<8}{name:<25}{card:<15}{bal_str:>15}")
    line("─", width=68)
    print()
