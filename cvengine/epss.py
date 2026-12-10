#Epss.py  Exploit Prediction Scoring System (FIRST.org EPSS) + CISA KEV enrichment
# Fetches real-world 30-day exploitation probability (EPSS) and CISA Known Exploited Vulnerabilities (KEV) status.
# Always fail-open: network timeouts or offline environments never break a scan.
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from cvengine import __version__ as VERSION

EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
KEV_TTL_SECONDS = 24 * 60 * 60
_KEV_MEM_CACHE = {"loaded_at": 0.0, "cves": None}


def extract_cves(vulns):
    found = []
    seen = set()
    for vuln in vulns or ():
        if not isinstance(vuln, dict):
            continue
        candidates = [vuln.get("id", "")] + list(vuln.get("aliases") or ())
        for raw in candidates:
            cid = str(raw or "").strip().upper()
            if cid and CVE_RE.match(cid) and cid not in seen:
                seen.add(cid)
                found.append(cid)
    return found


def query_epss(cves, timeout=6):
    # Batch query FIRST.org EPSS API (up to 50 CVEs per GET); returns {CVE: {"epss": float, "percentile": float}}
    unique = sorted({str(c).strip().upper() for c in (cves or ()) if CVE_RE.match(str(c).strip())})
    if not unique:
        return {}
    out = {}
    chunk_size = 50
    for i in range(0, len(unique), chunk_size):
        batch = unique[i:i + chunk_size]
        qs = urllib.parse.urlencode({"cve": ",".join(batch)})
        req = urllib.request.Request(
            f"{EPSS_API_URL}?{qs}",
            headers={"User-Agent": f"CVEngine/{VERSION}", "Accept": "application/json"},
        )
        try:
            # cvengine: ignore[ssrf-request] -- hardcoded FIRST.org EPSS_API_URL constant
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, OSError, ValueError):
            continue
        for row in data.get("data") or ():
            cid = str(row.get("cve") or "").strip().upper()
            try:
                epss_val = float(row.get("epss"))
                pct_val = float(row.get("percentile"))
            except (TypeError, ValueError):
                continue
            if cid:
                out[cid] = {"epss": epss_val, "percentile": pct_val}
    return out


def _kev_cache_path():
    return os.path.expanduser(os.environ.get("CVENGINE_KEV_CACHE", "~/.cvengine_kev.json"))


def load_kev_set(timeout=5, ttl_seconds=KEV_TTL_SECONDS):
    now = time.time()
    if _KEV_MEM_CACHE["cves"] is not None and (now - _KEV_MEM_CACHE["loaded_at"]) < ttl_seconds:
        return _KEV_MEM_CACHE["cves"]

    cache_path = _kev_cache_path()
    try:
        if os.path.isfile(cache_path):
            with open(cache_path, encoding="utf-8") as handle:
                cached = json.load(handle)
            ts = float(cached.get("updated_at", 0))
            if (now - ts) < ttl_seconds and isinstance(cached.get("cves"), list):
                cves = frozenset(cached["cves"])
                _KEV_MEM_CACHE["cves"] = cves
                _KEV_MEM_CACHE["loaded_at"] = now
                return cves
    except (OSError, ValueError, TypeError):
        pass

    req = urllib.request.Request(
        CISA_KEV_URL,
        headers={"User-Agent": f"CVEngine/{VERSION}", "Accept": "application/json"},
    )
    try:
        # cvengine: ignore[ssrf-request] -- hardcoded CISA_KEV_URL constant
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        cves = frozenset(
            str(item.get("cveID") or "").strip().upper()
            for item in (payload.get("vulnerabilities") or ())
            if isinstance(item, dict) and item.get("cveID")
        )
        if cves:
            try:
                with open(cache_path, "w", encoding="utf-8") as handle:
                    json.dump({"updated_at": now, "cves": sorted(cves)}, handle)
            except OSError:
                pass
            _KEV_MEM_CACHE["cves"] = cves
            _KEV_MEM_CACHE["loaded_at"] = now
            return cves
    except (urllib.error.URLError, OSError, ValueError):
        pass
    return frozenset()


def enrich_package_vulns(vulns_lists, timeout=6):
    # Given a list of OSV vuln lists (one per vulnerable package), batch-fetch EPSS + CISA KEV in parallel
    per_pkg_cves = [extract_cves(vlist) for vlist in vulns_lists]
    all_cves = sorted({c for sub in per_pkg_cves for c in sub})
    if not all_cves:
        return [{"cves": [], "epss": None, "epss_percentile": None, "kev": False, "by_cve": {}} for _ in vulns_lists]

    with ThreadPoolExecutor(max_workers=2) as pool:
        epss_fut = pool.submit(query_epss, all_cves, timeout)
        kev_fut = pool.submit(load_kev_set, min(timeout, 5))
        epss_map = epss_fut.result()
        kev_set = kev_fut.result()

    enriched = []
    for cves in per_pkg_cves:
        best_epss = None
        best_pct = None
        any_kev = False
        by_cve = {}
        for cid in cves:
            info = epss_map.get(cid)
            is_kev = cid in kev_set
            if is_kev:
                any_kev = True
            if info:
                by_cve[cid] = {"epss": info["epss"], "percentile": info["percentile"], "kev": is_kev}
                if best_epss is None or info["epss"] > best_epss:
                    best_epss = info["epss"]
                    best_pct = info["percentile"]
            elif is_kev:
                by_cve[cid] = {"epss": None, "percentile": None, "kev": True}
        enriched.append({
            "cves": cves,
            "epss": best_epss,
            "epss_percentile": best_pct,
            "kev": any_kev,
            "by_cve": by_cve,
        })
    return enriched


def _ordinal(n):
    n = int(n)
    if 11 <= (n % 100) <= 13:
        return f"{n}th"
    return f"{n}{({1: 'st', 2: 'nd', 3: 'rd'}).get(n % 10, 'th')}"


def format_epss_badge(epss, percentile=None, kev=False):
    parts = []
    if epss is not None:
        pct_str = f" ({_ordinal(round(percentile * 100))} pct)" if percentile is not None else ""
        parts.append(f"EPSS {epss * 100:.1f}%{pct_str}")
    if kev:
        parts.append("[CISA KEV]")
    return " ".join(parts)
