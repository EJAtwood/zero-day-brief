#!/usr/bin/env python3
"""
Zero Day & Supply Chain Brief - feed collector.

Pulls public threat feeds and writes brief.json for dashboard.html.
Standard library only (Python 3.8+). No API keys required.

Sources
  - CISA Known Exploited Vulnerabilities (KEV) catalog
  - FIRST EPSS scores for recent KEV and new critical CVEs
  - NVD CVE API 2.0: new CRITICAL CVEs, and CVSS vectors for recent KEV adds
  - OSV.dev: malicious packages (MAL-*) and new critical/high package advisories
  - Security news RSS, filtered and scored for zero day / exploitation / supply chain
  - CISA Vulnrichment (github.com/cisagov/vulnrichment): CISA's own SSVC decision
    point values (Exploitation, Automatable, Technical Impact) per CVE, read from
    raw.githubusercontent.com. Used in place of the CVSS-derived estimates when present.
  - VulnCheck KEV (api.vulncheck.com, free community token): exploitation evidence that
    often lands days before CISA KEV, with report links and exploit (XDB) counts
  - Public exploit / PoC indexes: Metasploit module metadata, Exploit-DB, nuclei templates
  - Vendor PSIRT feeds: Microsoft MSRC, Cisco, Palo Alto, Fortinet, Ivanti, Chrome releases

Usage
  python collect.py                       # writes ./brief.json
  python collect.py --out C:\\path\\brief.json --analysis analysis.json
Env
  NVD_API_KEY          optional, raises NVD rate limits
  VULNCHECK_API_TOKEN  VulnCheck community token. In the Claude cloud environment it is
                       injected as a network secret instead, so it is not needed there.
  HTTPS_PROXY   honored by urllib for corporate proxies
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import email.utils
import gzip
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

UA = "ZeroDayBrief/1.0 (+self-hosted dashboard)"
TIMEOUT = 30
NOW = dt.datetime.now(dt.timezone.utc)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_CSV = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/modified_id.csv"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
VULNRICH_RAW = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop/{year}/{bucket}xxx/{cve}.json"
VULNCHECK_KEV = "https://api.vulncheck.com/v3/index/vulncheck-kev"
MSF_META = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
EDB_CSV = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
NUCLEI_CVES = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
PSIRT_FEEDS = [
    ("Microsoft MSRC", "https://api.msrc.microsoft.com/update-guide/rss"),
    ("Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"),
    ("Palo Alto PSIRT", "https://security.paloaltonetworks.com/rss.xml"),
    ("Fortinet PSIRT", "https://filestore.fortinet.com/fortiguard/rss/ir.xml"),
    ("Ivanti", "https://www.ivanti.com/blog/topics/security-advisory/rss"),
    ("Chrome releases", "http://feeds.feedburner.com/GoogleChromeReleases"),
]
PSIRT_DAYS = 7
CVE_RX = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
OSV_ECOSYSTEMS = ["npm", "PyPI", "Maven", "Go", "NuGet", "crates.io", "RubyGems", "Packagist"]

NEWS_FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("The Record", "https://therecord.media/feed"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed.xml"),
]

# (regex, weight, tag)
NEWS_RULES = [
    (r"zero[- ]?day|0[- ]?day", 6, "zero-day"),
    (r"actively exploited|exploited in the wild|in[- ]the[- ]wild|under (active )?attack|mass exploit", 5, "exploited"),
    (r"\bKEV\b|known exploited", 4, "kev"),
    (r"supply[- ]chain|malicious (npm|pypi|package|packages|extension)|typosquat|backdoor(ed)?|compromised (package|update|build)|\bnpm\b|\bpypi\b|github action", 4, "supply-chain"),
    (r"emergency|out[- ]of[- ]band|patch now|urgent", 3, "urgent"),
    (r"ransomware", 2, "ransomware"),
    (r"\bbank|financial|fintech|payment|swift\b", 2, "finserv"),
    (r"CVE-\d{4}-\d{4,7}", 1, "cve"),
    (r"remote code execution|\bRCE\b|auth(entication)? bypass|pre-auth", 2, "rce/bypass"),
]

SOURCES = []


def log(msg):
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def http_get(url, headers=None, byte_range=None, retries=2):
    h = {"User-Agent": UA, "Accept-Encoding": "gzip"}
    if headers:
        h.update(headers)
    if byte_range:
        h["Range"] = f"bytes=0-{byte_range}"
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                data = r.read()
                if r.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                return data
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise  # a missing file is an answer, not a transient failure
            last = e
            time.sleep(1.5 * (attempt + 1))
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(1.5 * (attempt + 1))
    raise last


def get_json(url, **kw):
    return json.loads(http_get(url, **kw).decode("utf-8", "replace"))


def source(name, url, fn):
    t0 = time.time()
    try:
        out = fn()
        n = out.get("_count") if isinstance(out, dict) else (len(out) if out is not None else 0)
        SOURCES.append({"name": name, "url": url, "ok": True, "count": n, "ms": int((time.time() - t0) * 1000)})
        log(f"OK   {name} ({n})")
        return out
    except Exception as e:  # noqa: BLE001
        SOURCES.append({"name": name, "url": url, "ok": False, "error": str(e)[:200], "ms": int((time.time() - t0) * 1000)})
        log(f"FAIL {name}: {e}")
        return None


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%S.000")


def parse_date(s):
    if not s:
        return None
    try:
        return email.utils.parsedate_to_datetime(s).astimezone(dt.timezone.utc)
    except Exception:  # noqa: BLE001
        pass
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?", s.strip())
    if m:
        tz = m.group(3) or "+00:00"
        tz = "+00:00" if tz == "Z" else (tz if ":" in tz else tz[:3] + ":" + tz[3:])
        try:
            return dt.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{tz}").astimezone(dt.timezone.utc)
        except Exception:  # noqa: BLE001
            pass
    try:
        return dt.datetime.strptime(s[:10], "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- CVSS / SSVC
def cvss_from_nvd(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        arr = m.get(key) or []
        if not arr:
            continue
        prim = next((x for x in arr if x.get("type") == "Primary"), arr[0])
        d = prim.get("cvssData", {})
        return {"version": d.get("version"), "score": d.get("baseScore"),
                "severity": d.get("baseSeverity"), "vector": d.get("vectorString"),
                "source": prim.get("source")}
    return None


def vector_parts(vec):
    if not vec:
        return {}
    return dict(p.split(":", 1) for p in vec.split("/") if ":" in p)


def ssvc_inputs(vec, exploitation):
    """Derive SSVC Automatable and Technical Impact from a CVSS vector (heuristic)."""
    p = vector_parts(vec)
    automatable = technical = None
    if p:
        ui = p.get("UI")
        automatable = "yes" if (p.get("AV") == "N" and p.get("AC") == "L" and p.get("PR") == "N" and ui in ("N", None)) else "no"
        if p.get("AT") == "P":
            automatable = "no"
        c = p.get("C") or p.get("VC")
        i = p.get("I") or p.get("VI")
        technical = "total" if (c == "H" and i == "H") or (p.get("S") == "C" and (c == "H" or i == "H")) else "partial"
    return {"exploitation": exploitation, "automatable": automatable, "technical_impact": technical}


EXPL_RANK = {"none": 0, "poc": 1, "active": 2}


# --------------------------------------------------------------- VulnCheck KEV
def vulncheck_headers():
    h = {"Accept": "application/json"}
    tok = os.environ.get("VULNCHECK_API_TOKEN")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h  # without a local token, the cloud proxy adds it as a network secret


def _vc_date(s):
    return (s or "")[:10] or None


def collect_vulncheck_kev(cisa_cves):
    """VulnCheck KEV entries added in the last 30 days, newest first (cursor paging)."""
    cutoff = (NOW - dt.timedelta(days=30)).date().isoformat()
    rows, cursor, pages = [], None, 0
    while pages < 15:
        q = {"sort": "date_added", "order": "desc", "limit": 100}
        q.update({"cursor": cursor} if cursor else {"start_cursor": "true"})
        try:
            data = get_json(VULNCHECK_KEV + "?" + urllib.parse.urlencode(q), headers=vulncheck_headers(), retries=1)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise RuntimeError(f"VulnCheck refused the request ({e.code}): token missing or invalid") from None
            raise
        pages += 1
        batch = data.get("data") or []
        stop = False
        for v in batch:
            added = _vc_date(v.get("date_added"))
            if added and added < cutoff:
                stop = True
                break
            reports = v.get("vulncheck_reported_exploitation") or []
            rdates = sorted(d for d in (_vc_date(r.get("date_added")) for r in reports) if d)
            xdb = v.get("vulncheck_xdb") or []
            for cve in v.get("cve") or []:
                rows.append({
                    "cve": cve, "vendor": v.get("vendorProject"), "product": v.get("product"),
                    "name": v.get("vulnerabilityName"), "desc": (v.get("shortDescription") or "")[:600],
                    "date_added": added, "cisa_date_added": _vc_date(v.get("cisa_date_added")),
                    "due": _vc_date(v.get("dueDate")), "action": v.get("required_action"),
                    "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                    "cwes": v.get("cwes") or [],
                    "reports": len(reports), "first_report": rdates[0] if rdates else None,
                    "report_urls": [r.get("url") for r in reports if r.get("url")][:6],
                    "canaries": bool(v.get("reported_exploited_by_vulncheck_canaries")),
                    "xdb": [{"id": x.get("xdb_id"), "url": x.get("xdb_url"), "type": x.get("exploit_type"),
                             "date_added": _vc_date(x.get("date_added"))} for x in xdb][:6],
                    "xdb_count": len(xdb),
                    "in_cisa_kev": cve in cisa_cves or bool(v.get("cisa_date_added")),
                })
        cursor = (data.get("_meta") or {}).get("next_cursor")
        if stop or not cursor or not batch:
            break
    by = {}
    for r in rows:
        by.setdefault(r["cve"], r)
    out = {"_count": len(by), "by_cve": by,
           "only": sorted((r for r in by.values() if not r["in_cisa_kev"]), key=lambda r: (r["date_added"] or "", r["cve"]), reverse=True)}
    return out


# --------------------------------------------------------------- PoC / exploit indexes
def collect_poc():
    """CVE -> public exploit evidence from Metasploit, Exploit-DB and nuclei. Each index fails on its own."""
    idx, ok = {}, []

    def add(cve, ev):
        idx.setdefault(cve.upper(), []).append(ev)

    def msf():
        d = get_json(MSF_META)
        n = 0
        for v in d.values():
            for ref in v.get("references") or []:
                if isinstance(ref, str) and ref.upper().startswith("CVE-"):
                    add(ref, {"src": "metasploit", "id": v.get("fullname"), "type": v.get("type"),
                              "date": (v.get("disclosure_date") or "")[:10] or None,
                              "url": "https://github.com/rapid7/metasploit-framework/blob/master" + (v.get("path") or "")})
                    n += 1
        return n

    def edb():
        import csv
        import io
        raw = http_get(EDB_CSV).decode("utf-8", "replace")
        n = 0
        for row in csv.DictReader(io.StringIO(raw)):
            for code in (row.get("codes") or "").split(";"):
                if code.upper().startswith("CVE-"):
                    add(code, {"src": "exploitdb", "id": row.get("id"), "type": row.get("type"),
                               "date": row.get("date_published"), "verified": row.get("verified") == "1",
                               "url": f"https://www.exploit-db.com/exploits/{row.get('id')}"})
                    n += 1
        return n

    def nuclei():
        n = 0
        for line in http_get(NUCLEI_CVES).decode("utf-8", "replace").splitlines():
            try:
                t = json.loads(line)
            except ValueError:
                continue
            cid = t.get("ID") or ""
            if cid.upper().startswith("CVE-"):
                add(cid, {"src": "nuclei", "id": cid, "type": "template",
                          "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + (t.get("file_path") or "")})
                n += 1
        return n

    with cf.ThreadPoolExecutor(max_workers=3) as ex:
        futs = {ex.submit(fn): name for name, fn in (("Metasploit", msf), ("Exploit-DB", edb), ("nuclei", nuclei))}
        for fu in cf.as_completed(futs):
            name = futs[fu]
            try:
                n = fu.result()
                ok.append(name)
                SOURCES.append({"name": f"PoC: {name}", "url": "", "ok": True, "count": n})
            except Exception as e:  # noqa: BLE001
                SOURCES.append({"name": f"PoC: {name}", "url": "", "ok": False, "error": str(e)[:200]})
    if not ok:
        raise RuntimeError("all PoC indexes failed")
    return {"_count": len(idx), "index": idx, "ok": ok}


# --------------------------------------------------------------- vendor PSIRT feeds
SEV_RX = [(re.compile(r"\bcritical\b", re.I), "CRITICAL"), (re.compile(r"\bhigh\b", re.I), "HIGH")]


def collect_psirt():
    cutoff = NOW - dt.timedelta(days=PSIRT_DAYS)

    def one(feed):
        name, url = feed
        root = ET.fromstring(http_get(url))
        ns = "{http://www.w3.org/2005/Atom}"
        entries = root.findall(".//item") or root.findall(f".//{ns}entry")
        out = []
        for it in entries[:400]:
            title = strip_html(_text(it, "title") or _text(it, f"{ns}title"))
            link = _text(it, "link")
            if not link:
                le = next((x for x in it.findall(f"{ns}link") if x.get("rel") in (None, "alternate")), None)
                link = le.get("href") if le is not None else ""
            pub = parse_date(_text(it, "pubDate") or _text(it, f"{ns}published") or _text(it, f"{ns}updated"))
            if not pub or pub < cutoff:
                continue
            body = strip_html(_text(it, "description") or _text(it, f"{ns}content") or _text(it, f"{ns}summary"))
            text = f"{title} {_text(it, 'guid')} {body}"
            cves = sorted({c.upper() for c in CVE_RX.findall(text)})
            if name == "Chrome releases" and not cves:
                continue  # only security-bearing Chrome posts
            sev = None
            m = re.search(r"CVSS(?:v3)?\s*(?:Score)?:?\s*(\d+(?:\.\d)?)", body, re.I)
            if m:
                sc = float(m.group(1))
                sev = "CRITICAL" if sc >= 9 else ("HIGH" if sc >= 7 else None)
            if not sev:
                head = f"{title} {body[:300]}"
                sev = next((lbl for rx, lbl in SEV_RX if rx.search(head)), None)
            out.append({"source": name, "title": title[:240], "link": link, "published": pub.isoformat(),
                        "summary": body[:400], "cves": cves[:40], "severity": sev,
                        "itw": bool(re.search(r"exploit(ed)? (for \S+ )?(exists )?in the wild|actively exploited|aware of (limited )?(active )?exploitation|has been exploited", text, re.I)),
                        "is_new": not re.search(r"informational change only|updated faq|corrected", body, re.I)})
        # MSRC repeats a CVE once per revision: keep the newest entry per vendor+title
        seen, dedup = set(), []
        for r in sorted(out, key=lambda r: r["published"], reverse=True):
            k = re.sub(r"\W+", "", r["title"].lower())[:90]
            if k not in seen:
                seen.add(k)
                dedup.append(r)
        return name, dedup

    items, ok_any = [], False
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(one, f): f for f in PSIRT_FEEDS}
        for fu in cf.as_completed(futs):
            name, url = futs[fu]
            try:
                _, rows = fu.result()
                ok_any = True
                SOURCES.append({"name": f"PSIRT: {name}", "url": url, "ok": True, "count": len(rows)})
                items.extend(rows)
            except Exception as e:  # noqa: BLE001
                SOURCES.append({"name": f"PSIRT: {name}", "url": url, "ok": False, "error": str(e)[:200]})
    if not ok_any:
        raise RuntimeError("all PSIRT feeds failed")
    return items


def score_psirt(items, exploited):
    """Rank vendor advisories: in-the-wild first, then severity, keyword rules and recency."""
    for r in items:
        text = f"{r['title']} {r['summary']}"
        score, tags = 3, ["vendor"]  # primary source floor
        hit = sorted(set(r["cves"]) & exploited)
        if r["itw"] or hit:
            score += 8
            tags.append("exploited")
        score += {"CRITICAL": 5, "HIGH": 2}.get(r["severity"], 0)
        for rx, w, tag in NEWS_RULES:
            if tag in ("cve", "kev", "exploited"):
                continue
            if re.search(rx, text, re.I):
                score += w // 2
                tags.append(tag)
        age_h = (NOW - parse_date(r["published"])).total_seconds() / 3600
        score += 3 if age_h < 24 else (1 if age_h < 72 else 0)
        r.update({"score": score, "tags": sorted(set(tags), key=tags.index), "exploited_cves": hit})
    items.sort(key=lambda r: (r["score"], r["published"]), reverse=True)
    per, out = {}, []
    for r in items:  # cap per vendor so a Patch Tuesday can't flood the wire
        per[r["source"]] = per.get(r["source"], 0) + 1
        if per[r["source"]] <= 15:
            out.append(r)
    return out[:60]


def vulnrichment_url(cve):
    m = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", cve or "")
    if not m:
        return None
    return VULNRICH_RAW.format(year=m.group(1), bucket=int(m.group(2)) // 1000, cve=cve)


def parse_vulnrichment(rec):
    """Pull CISA-ADP's SSVC decision point values out of a CVE JSON 5 record."""
    for adp in (rec.get("containers") or {}).get("adp") or []:
        if (adp.get("providerMetadata") or {}).get("shortName") != "CISA-ADP":
            continue
        for m in adp.get("metrics") or []:
            o = m.get("other") or {}
            if o.get("type") != "ssvc":
                continue
            c = o.get("content") or {}
            opts = {}
            for d in c.get("options") or []:
                for k, v in d.items():
                    opts[k.strip().lower()] = str(v).strip().lower()
            e = opts.get("exploitation")
            e = "poc" if e in ("poc", "public poc") else e
            a = opts.get("automatable")
            t = opts.get("technical impact")
            return {
                "exploitation": e if e in EXPL_RANK else None,
                "automatable": a if a in ("yes", "no") else None,
                "technical_impact": t if t in ("partial", "total") else None,
                "timestamp": c.get("timestamp"), "version": c.get("version"), "role": c.get("role"),
            }
    return None


def collect_vulnrichment(cves):
    """CISA Vulnrichment SSVC values for each CVE. 404 = not enriched yet (normal for new CVEs)."""
    cves = sorted({c for c in cves if vulnrichment_url(c)})
    out, errors = {}, 0

    def one(cve):
        try:
            return cve, parse_vulnrichment(get_json(vulnrichment_url(cve), retries=1))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return cve, None
            raise

    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for fut in cf.as_completed([ex.submit(one, c) for c in cves]):
            try:
                cve, v = fut.result()
                if v:
                    out[cve] = v
            except Exception:  # noqa: BLE001
                errors += 1
    if cves and errors == len(cves):
        raise RuntimeError(f"all {errors} Vulnrichment lookups failed")
    out["_count"] = len(out)
    out["_checked"] = len(cves)
    out["_errors"] = errors
    return out


def merge_ssvc(cvss_vec, local_expl, local_src, vr, in_kev):
    """Combine local evidence with CISA Vulnrichment.

    Exploitation: the strongest evidence wins (none < poc < active). A KEV listing is
    newer than a Vulnrichment snapshot taken before it, so it is never downgraded.
    Automatable / Technical Impact: CISA's analyst values win; the CVSS heuristic fills gaps.
    """
    est = ssvc_inputs(cvss_vec, local_expl)
    out = dict(est)
    src = {"exploitation": local_src,
           "automatable": "cvss" if est["automatable"] else None,
           "technical_impact": "cvss" if est["technical_impact"] else None}
    if vr:
        ve = vr.get("exploitation")
        if ve and EXPL_RANK[ve] > EXPL_RANK[local_expl]:
            out["exploitation"], src["exploitation"] = ve, "vulnrichment"
        elif ve and ve == local_expl and local_src == "none":
            src["exploitation"] = "vulnrichment"
        for f in ("automatable", "technical_impact"):
            if vr.get(f):
                out[f], src[f] = vr[f], "vulnrichment"
        out["vulnrichment"] = {k: vr.get(k) for k in ("exploitation", "automatable", "technical_impact", "timestamp", "version")}
    out["cvss_estimate"] = {"automatable": est["automatable"], "technical_impact": est["technical_impact"]}
    out["in_kev"] = bool(in_kev)
    out["src"] = src
    return out


# ------------------------------------------------------------------- collectors
def collect_kev():
    data = get_json(KEV_URL)
    vulns = data.get("vulnerabilities", [])
    cutoff30 = (NOW - dt.timedelta(days=30)).date()
    recent = []
    by_day = {}
    for v in vulns:
        try:
            added = dt.date.fromisoformat(v["dateAdded"])
        except Exception:  # noqa: BLE001
            continue
        if added >= cutoff30:
            by_day[v["dateAdded"]] = by_day.get(v["dateAdded"], 0) + 1
            recent.append({
                "cve": v.get("cveID"), "vendor": v.get("vendorProject"), "product": v.get("product"),
                "name": v.get("vulnerabilityName"), "date_added": v.get("dateAdded"), "due": v.get("dueDate"),
                "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                "action": v.get("requiredAction"), "desc": v.get("shortDescription"),
                "cwes": v.get("cwes") or [], "notes": v.get("notes"),
            })
    recent.sort(key=lambda r: (r["date_added"], r["cve"]), reverse=True)
    days = []
    for i in range(29, -1, -1):
        d = (NOW - dt.timedelta(days=i)).date().isoformat()
        days.append({"date": d, "n": by_day.get(d, 0)})
    today = NOW.date()
    return {
        "_count": len(recent),
        "catalog_version": data.get("catalogVersion"), "date_released": data.get("dateReleased"),
        "total": data.get("count") or len(vulns), "recent": recent, "by_day": days,
        "added_1d": sum(1 for r in recent if dt.date.fromisoformat(r["date_added"]) >= today - dt.timedelta(days=1)),
        "added_7d": sum(1 for r in recent if dt.date.fromisoformat(r["date_added"]) >= today - dt.timedelta(days=7)),
        "added_30d": len(recent),
        "ransomware_30d": sum(1 for r in recent if r["ransomware"]),
    }


def nvd_headers():
    k = os.environ.get("NVD_API_KEY")
    return {"apiKey": k} if k else None


def nvd_query(params):
    url = NVD_URL + "?" + urllib.parse.urlencode(params, safe=":")
    return get_json(url, headers=nvd_headers())


def collect_nvd_kev_vectors(kev):
    """CVSS vectors for KEV entries added in the last 30 days (one NVD call)."""
    if not kev:
        return {}
    q = {"hasKev": "", "kevStartDate": iso(NOW - dt.timedelta(days=30)), "kevEndDate": iso(NOW), "resultsPerPage": 200}
    url = NVD_URL + "?" + urllib.parse.urlencode(q, safe=":").replace("hasKev=&", "hasKev&")
    data = get_json(url, headers=nvd_headers())
    out = {}
    for item in data.get("vulnerabilities", []):
        c = item.get("cve", {})
        out[c.get("id")] = cvss_from_nvd(c)
    out["_count"] = len(out)
    return out


def collect_nvd_critical():
    start, end = NOW - dt.timedelta(hours=72), NOW
    seen, rows = set(), []
    for sev_key in ("cvssV3Severity", "cvssV4Severity"):
        data = nvd_query({"pubStartDate": iso(start), "pubEndDate": iso(end), sev_key: "CRITICAL", "resultsPerPage": 200})
        for item in data.get("vulnerabilities", []):
            c = item.get("cve", {})
            cid = c.get("id")
            if cid in seen:
                continue
            seen.add(cid)
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            rows.append({"cve": cid, "published": c.get("published"), "cvss": cvss_from_nvd(c),
                         "desc": desc[:600], "kev": bool(c.get("cisaExploitAdd")),
                         "refs": [r.get("url") for r in c.get("references", [])[:4]]})
        if not os.environ.get("NVD_API_KEY"):
            time.sleep(6.5)  # public rate limit: 5 req / 30 s
    rows.sort(key=lambda r: r["published"] or "", reverse=True)
    return rows


def collect_epss(cves):
    cves = [c for c in dict.fromkeys(cves) if c]
    out = {}
    for i in range(0, len(cves), 80):
        chunk = cves[i:i + 80]
        data = get_json(EPSS_URL + "?cve=" + ",".join(chunk))
        for d in data.get("data", []):
            out[d["cve"]] = {"epss": float(d.get("epss", 0)), "pct": float(d.get("percentile", 0))}
    out["_count"] = len(out)
    return out


def _osv_detail(vid):
    try:
        return get_json(OSV_VULN.format(id=vid))
    except Exception:  # noqa: BLE001
        return None


def collect_osv():
    cutoff = NOW - dt.timedelta(hours=48)
    mal_ids, ghsa_ids = [], []
    for eco in OSV_ECOSYSTEMS:
        try:
            raw = http_get(OSV_CSV.format(eco=urllib.parse.quote(eco)), byte_range=120000).decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001
            log(f"     OSV {eco} index failed: {e}")
            continue
        n_mal = n_gh = 0
        for line in raw.splitlines():
            if "," not in line:
                continue
            ts, vid = line.split(",", 1)
            d = parse_date(ts)
            if not d or d < cutoff:
                break
            if vid.startswith("MAL-") and n_mal < 40:
                mal_ids.append((eco, vid)); n_mal += 1
            elif vid.startswith("GHSA-") and n_gh < 40:
                ghsa_ids.append((eco, vid)); n_gh += 1
    ids = list(dict.fromkeys(mal_ids + ghsa_ids))
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        details = dict(zip(ids, ex.map(lambda t: _osv_detail(t[1]), ids)))
    malicious, advisories = [], []
    for (eco, vid), v in details.items():
        if not v:
            continue
        pub = parse_date(v.get("published"))
        aff = v.get("affected") or [{}]
        pkgs = sorted({(a.get("package") or {}).get("name", "?") for a in aff})
        base = {"id": vid, "eco": eco, "pkg": ", ".join(pkgs)[:120], "summary": (v.get("summary") or v.get("details") or "")[:300],
                "published": v.get("published"), "url": f"https://osv.dev/vulnerability/{vid}"}
        if vid.startswith("MAL-"):
            if pub and pub >= cutoff:
                malicious.append(base)
        else:
            sev = ((v.get("database_specific") or {}).get("severity") or "").upper()
            if sev in ("CRITICAL", "HIGH") and pub and pub >= NOW - dt.timedelta(hours=72):
                cvss = next((s.get("score") for s in v.get("severity", []) if s.get("type", "").startswith("CVSS")), None)
                base.update({"severity": sev, "cves": [a for a in v.get("aliases", []) if a.startswith("CVE-")], "vector": cvss})
                advisories.append(base)
    malicious.sort(key=lambda r: r["published"] or "", reverse=True)
    advisories.sort(key=lambda r: (r["severity"] != "CRITICAL", -(parse_date(r["published"]) or NOW).timestamp()))
    return {"_count": len(malicious) + len(advisories), "malicious": malicious, "advisories": advisories}


def _text(el, tag):
    x = el.find(tag)
    return (x.text or "").strip() if x is not None and x.text else ""


def strip_html(s):
    s = re.sub(r"<[^>]+>", " ", s or "")
    s = re.sub(r"&#?\w+;", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def collect_news():
    cutoff = NOW - dt.timedelta(hours=72)
    items = []

    def one(feed):
        name, url = feed
        raw = http_get(url, headers={"User-Agent": "Mozilla/5.0 " + UA})
        root = ET.fromstring(raw)
        out = []
        ns = {"a": "http://www.w3.org/2005/Atom"}
        entries = root.findall(".//item") or root.findall(".//a:entry", ns)
        for it in entries[:60]:
            title = _text(it, "title") or _text(it, "{http://www.w3.org/2005/Atom}title")
            link = _text(it, "link")
            if not link:
                le = it.find("{http://www.w3.org/2005/Atom}link")
                link = le.get("href") if le is not None else ""
            pub = parse_date(_text(it, "pubDate") or _text(it, "{http://www.w3.org/2005/Atom}updated") or _text(it, "{http://purl.org/dc/elements/1.1/}date"))
            desc = strip_html(_text(it, "description") or _text(it, "{http://www.w3.org/2005/Atom}summary"))[:400]
            out.append({"title": strip_html(title), "link": link, "source": name,
                        "published": pub.isoformat() if pub else None, "_pub": pub, "summary": desc})
        return name, out

    ok_any = False
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(one, f): f for f in NEWS_FEEDS}
        for fu in cf.as_completed(futs):
            name, url = futs[fu]
            t0 = time.time()
            try:
                _, rows = fu.result()
                ok_any = True
                SOURCES.append({"name": f"News: {name}", "url": url, "ok": True, "count": len(rows), "ms": int((time.time() - t0) * 1000)})
                items.extend(rows)
            except Exception as e:  # noqa: BLE001
                SOURCES.append({"name": f"News: {name}", "url": url, "ok": False, "error": str(e)[:200]})
    if not ok_any:
        raise RuntimeError("all news feeds failed")
    scored = []
    seen_titles = set()
    for it in items:
        if it["_pub"] and it["_pub"] < cutoff:
            continue
        text = f"{it['title']} {it['summary']}"
        score, tags = 0, []
        for rx, w, tag in NEWS_RULES:
            if re.search(rx, it["title"], re.I):
                score += w
                tags.append(tag)
            elif re.search(rx, it["summary"], re.I):
                score += w // 2
                tags.append(tag)
        if score < 3:
            continue
        key = re.sub(r"\W+", "", it["title"].lower())[:60]
        if key in seen_titles:
            continue
        seen_titles.add(key)
        # recency boost
        if it["_pub"]:
            age_h = (NOW - it["_pub"]).total_seconds() / 3600
            score += 3 if age_h < 12 else (1 if age_h < 24 else 0)
        it["score"] = score
        it["tags"] = tags
        it["cves"] = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.I)))
        del it["_pub"]
        scored.append(it)
    scored.sort(key=lambda r: (r["score"], r["published"] or ""), reverse=True)
    return scored[:60]


# ------------------------------------------------------------------------ main
def build(analysis_path=None):
    SOURCES.clear()
    kev = source("CISA KEV", KEV_URL, collect_kev)
    cisa_set = {r["cve"] for r in (kev or {}).get("recent", [])}
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        f_osv = ex.submit(source, "OSV supply chain", "https://osv.dev", collect_osv)
        f_news = ex.submit(source, "News wire", "rss", collect_news)
        f_vc = ex.submit(source, "VulnCheck KEV", VULNCHECK_KEV, lambda: collect_vulncheck_kev(cisa_set))
        f_poc = ex.submit(source, "PoC indexes", "", collect_poc)
        f_psirt = ex.submit(source, "Vendor PSIRT", "", collect_psirt)
        kev_vec = source("NVD vectors for recent KEV", NVD_URL, lambda: collect_nvd_kev_vectors(kev))
        if not os.environ.get("NVD_API_KEY"):
            time.sleep(6.5)
        nvd = source("NVD new critical CVEs (72h)", NVD_URL, collect_nvd_critical)
        osv, news = f_osv.result(), f_news.result()
        vc, poc, psirt = f_vc.result() or {}, (f_poc.result() or {}).get("index", {}), f_psirt.result()

    vc_by = vc.get("by_cve", {})
    vc_only = vc.get("only", [])[:80]
    cves = list(dict.fromkeys([r["cve"] for r in (kev or {}).get("recent", [])] + [r["cve"] for r in (nvd or [])]
                              + [r["cve"] for r in vc_only]))
    epss = source("FIRST EPSS", EPSS_URL, lambda: collect_epss(cves)) or {}
    vr = source("CISA Vulnrichment SSVC", "https://github.com/cisagov/vulnrichment",
                lambda: collect_vulnrichment(cves)) or {}
    exploited = cisa_set | set(vc_by)
    if psirt is not None:
        psirt = score_psirt(psirt, exploited)

    def evidence(cve):
        e = {}
        v = vc_by.get(cve)
        if v:
            e["vulncheck"] = {k: v[k] for k in ("date_added", "first_report", "reports", "report_urls", "canaries", "xdb", "xdb_count")}
        p = poc.get(cve)
        if p:
            e["poc"] = p[:8]
            e["poc_count"] = len(p)
        ps = [{"source": x["source"], "title": x["title"], "link": x["link"]} for x in (psirt or []) if cve in x["cves"]][:4]
        if ps:
            e["psirt"] = ps
        return e

    def lead_days(cisa_date, vc_date):
        try:
            return (dt.date.fromisoformat(cisa_date) - dt.date.fromisoformat(vc_date)).days
        except Exception:  # noqa: BLE001
            return None

    kev_set = set()
    if kev:
        for r in kev["recent"]:
            kev_set.add(r["cve"])
            r["epss"] = epss.get(r["cve"])
            r["cvss"] = (kev_vec or {}).get(r["cve"])
            r["ssvc"] = merge_ssvc((r["cvss"] or {}).get("vector"), "active", "kev", vr.get(r["cve"]), True)
            r["evidence"] = evidence(r["cve"])
            v = vc_by.get(r["cve"])
            if v and v.get("date_added"):
                r["vc_lead_days"] = lead_days(r["date_added"], v["date_added"])
    for r in nvd or []:
        r["epss"] = epss.get(r["cve"])
        in_kev = r["cve"] in kev_set or r.get("kev")
        news_hit = any(r["cve"] in n.get("cves", []) for n in (news or []))
        p = poc.get(r["cve"])
        if in_kev:
            expl, why = "active", "kev"
        elif r["cve"] in vc_by:
            expl, why = "active", "vulncheck"
        elif p:
            expl, why = "poc", p[0]["src"]
        elif news_hit:
            expl, why = "poc", "news"
        else:
            expl, why = "none", "none"
        r["ssvc"] = merge_ssvc((r["cvss"] or {}).get("vector"), expl, why, vr.get(r["cve"]), in_kev)
        r["evidence"] = evidence(r["cve"])
    for r in vc_only:
        r["source"] = "vulncheck"
        r["epss"] = epss.get(r["cve"])
        r["cvss"] = None
        r["ssvc"] = merge_ssvc(None, "active", "vulncheck", vr.get(r["cve"]), False)
        r["evidence"] = evidence(r["cve"])

    brief = {
        "schema": 1,
        "generated_at": NOW.isoformat(),
        "generator": "collect.py",
        "sources": SOURCES[:],
        "kev": kev, "nvd_critical": nvd, "supply_chain": osv, "news": news,
        "vulncheck_kev": ({"count_30d": len(vc_by), "only_30d": len(vc.get("only", [])), "only": vc_only} if vc else None),
        "psirt": psirt,
        "analysis": None,
    }
    if analysis_path and os.path.exists(analysis_path):
        try:
            with open(analysis_path, encoding="utf-8") as f:
                brief["analysis"] = json.load(f)
        except Exception as e:  # noqa: BLE001
            log(f"analysis.json unreadable: {e}")
    return brief


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--out", default=os.path.join(here, "brief.json"))
    ap.add_argument("--analysis", default=os.path.join(here, "analysis.json"),
                    help="optional curated analysis JSON merged into the brief")
    ap.add_argument("--merge-only", action="store_true",
                    help="do not pull feeds; just merge --analysis into the existing --out brief")
    a = ap.parse_args()
    if a.merge_only:
        with open(a.out, encoding="utf-8") as f:
            brief = json.load(f)
        with open(a.analysis, encoding="utf-8") as f:
            brief["analysis"] = json.load(f)
        with open(a.out + ".tmp", "w", encoding="utf-8") as f:
            json.dump(brief, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(a.out + ".tmp", a.out)
        log(f"merged {a.analysis} into {a.out}")
        return 0
    t0 = time.time()
    brief = build(a.analysis)
    tmp = a.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(brief, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, a.out)
    ok = sum(1 for s in brief["sources"] if s["ok"])
    log(f"wrote {a.out} in {time.time() - t0:.1f}s ({ok}/{len(brief['sources'])} sources ok)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
