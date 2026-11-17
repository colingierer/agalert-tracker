"""Source retrieval and parsing.

Every fetched document is treated strictly as data: parsers extract fixed
fields with regexes / structured lookups and never execute, evaluate, or
act on fetched text. Swap this module out to track different sources.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

import requests
from bs4 import BeautifulSoup

SEVERITY_RANK = {"critical": 4, "high": 3, "important": 3, "medium": 2, "moderate": 2, "low": 1}
NOT_STATED = "Not stated"


@dataclass
class Record:
    source: str          # config source name
    product: str
    name: str            # update name or build
    release_date: str    # YYYY-MM-DD
    severity: str        # vendor-stated, or "Not stated"
    source_url: str
    retrieved: str       # ISO UTC timestamp
    key: str             # stable identity used for New / Previously reported
    note: str = ""
    label: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class SourceResult:
    name: str
    product: str
    url: str
    status: str = "OK"               # OK | FAILED
    reason: str = ""                  # timeout, HTTP 404, blocked, no data found, ...
    records: list = field(default_factory=list)
    notes: list = field(default_factory=list)   # retries, skipped rows, etc.
    attempts: int = 0


class FetchError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def severity_rank(sev: str) -> int:
    return SEVERITY_RANK.get((sev or "").strip().lower(), 0)


def is_critical(sev: str) -> bool:
    return (sev or "").strip().lower() == "critical"


# --------------------------------------------------------------------------- fetch

def fetch(url: str, fetch_cfg: dict, result: SourceResult, accept: str | None = None) -> requests.Response:
    """GET with a timeout and the configured number of retries."""
    headers = {"User-Agent": fetch_cfg.get("user_agent", "AgAlertTracker/1.0")}
    if accept:
        headers["Accept"] = accept
    tries = 1 + int(fetch_cfg.get("retries", 1))
    last = "error"
    for attempt in range(1, tries + 1):
        result.attempts += 1
        try:
            resp = requests.get(url, headers=headers, timeout=fetch_cfg.get("timeout_seconds", 60))
            if resp.status_code in (401, 403, 429, 451):
                last = f"blocked (HTTP {resp.status_code})"
            elif resp.status_code >= 400:
                last = f"error (HTTP {resp.status_code})"
            else:
                return resp
        except requests.Timeout:
            last = "timeout"
        except requests.RequestException as exc:
            last = f"error ({type(exc).__name__})"
        if attempt < tries:
            result.notes.append(f"{result.name}: attempt {attempt} failed ({last}); retrying")
    raise FetchError(last)


# --------------------------------------------------------------------------- parsers

def _ymd(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d")


def parse_msrc_cvrf(src: dict, fetch_cfg: dict, result: SourceResult, now_iso: str):
    """MSRC CVRF v3: list monthly bulletins, then group CVEs affecting the
    configured product by KB (one record per security update)."""
    opts = src.get("options", {})
    match = opts["product_match"].lower()
    months_back = int(opts.get("months_back", 2))

    listing = fetch(src["url"], fetch_cfg, result, accept="application/json").json()
    docs = [d for d in listing.get("value", []) if d.get("CvrfUrl") and d.get("InitialReleaseDate")]
    docs.sort(key=lambda d: d["InitialReleaseDate"], reverse=True)
    if not docs:
        raise FetchError("no data found")

    kbs: dict[str, dict] = {}
    for doc in docs[:months_back]:
        cvrf = fetch(doc["CvrfUrl"], fetch_cfg, result, accept="application/json").json()
        names = cvrf.get("ProductTree", {}).get("FullProductName", [])
        # Exact OS product names only (e.g. "Windows 11 Version 26H2 for x64-based Systems"),
        # not add-ons like "HEVC Video Extensions on Windows 11 version 26H2".
        ids = {p["ProductID"] for p in names if str(p.get("Value", "")).lower().startswith(match)}
        if not ids:
            result.notes.append(f"{result.name}: {doc['ID']} lists no '{opts['product_match']}' products")
            continue
        for vuln in cvrf.get("Vulnerability", []):
            sev = NOT_STATED
            for t in vuln.get("Threats", []):
                if t.get("Type") == 3 and ids & set(t.get("ProductID", [])):
                    val = (t.get("Description") or {}).get("Value", "")
                    if severity_rank(val) > severity_rank(sev):
                        sev = val
            for rem in vuln.get("Remediations", []):
                if rem.get("Type") != 2 or not (ids & set(rem.get("ProductID", []))):
                    continue
                kb = str((rem.get("Description") or {}).get("Value", "")).strip()
                if not re.fullmatch(r"\d{6,8}", kb):
                    continue
                e = kbs.setdefault(kb, {"cves": set(), "crit": set(), "sev": NOT_STATED, "per_doc": {},
                                        "build": rem.get("FixedBuild") or "", "url": ""})
                d = e["per_doc"].setdefault(doc["ID"], {"date": doc["InitialReleaseDate"][:10], "n": 0})
                d["n"] += 1
                e["cves"].add(vuln.get("CVE"))
                if is_critical(sev):
                    e["crit"].add(vuln.get("CVE"))
                if severity_rank(sev) > severity_rank(e["sev"]):
                    e["sev"] = sev
                url = rem.get("URL") or ""
                if url.startswith("https://") and "microsoft.com" in url and not e["url"]:
                    e["url"] = url

    for kb, e in kbs.items():
        build = f", build {e['build']}" if e["build"] else ""
        # Remediation dates are not populated in CVRF, and a KB can be added
        # retroactively to older CVEs in an earlier month's bulletin. The KB's
        # home bulletin is the one where it fixes the most CVEs; its release
        # date is that bulletin's release date.
        home, info = max(e["per_doc"].items(), key=lambda kv: kv[1]["n"])
        e["doc"], e["date"] = home, info["date"]
        others = sorted(d for d in e["per_doc"] if d != home)
        bulletins = home + (f"; also in {', '.join(others)}" if others else "")
        result.records.append(Record(
            source=src["name"], product=f"{src['product']} {src['version']}",
            name=f"KB{kb}{build}", release_date=e["date"], severity=e["sev"].title() if e["sev"] != NOT_STATED else NOT_STATED,
            source_url=e["url"] or f"https://msrc.microsoft.com/update-guide/releaseNote/{e['doc']}",
            retrieved=now_iso, key=f"msrc:KB{kb}",
            note=f"{len(e['cves'])} CVEs, {len(e['crit'])} Critical ({bulletins})"))
    result.records.sort(key=lambda r: r.release_date, reverse=True)


def parse_apple_table(src: dict, fetch_cfg: dict, result: SourceResult, now_iso: str):
    """Apple security releases page: HTML table, rows NOT in date order."""
    opts = src.get("options", {})
    name_re = re.compile(opts["name_regex"])
    html = fetch(src["url"], fetch_cfg, result).text
    soup = BeautifulSoup(html, "html.parser")
    rows = []
    for tr in soup.find_all("tr"):
        cells = tr.find_all("td")
        if len(cells) < 3:
            continue
        name = " ".join(cells[0].get_text(" ", strip=True).split())
        title = re.split(r"\s+This update has", name)[0].strip()
        if not name_re.search(title):
            continue
        date_txt = " ".join(cells[-1].get_text(" ", strip=True).split())
        try:
            rdate = datetime.strptime(date_txt, "%d %b %Y")
        except ValueError:
            result.notes.append(f"{result.name}: unparseable date '{date_txt[:30]}' for '{title[:40]}'")
            continue
        link = cells[0].find("a", href=True)
        href = link["href"] if link else src["url"]
        if href.startswith("/"):
            href = "https://support.apple.com" + href
        if not href.startswith("https://support.apple.com"):
            href = src["url"]
        note = "No published CVE entries" if "no published CVE entries" in name else ""
        rows.append((rdate, title, href, note))
    rows.sort(key=lambda r: r[0], reverse=True)   # sort by release date in code
    for rdate, title, href, note in rows[: int(opts.get("max_items", 10))]:
        result.records.append(Record(
            source=src["name"], product=src["product"], name=title, release_date=_ymd(rdate),
            severity=NOT_STATED, source_url=href, retrieved=now_iso,
            key=f"apple:{title}|{_ymd(rdate)}", note=note))


ATOM = {"a": "http://www.w3.org/2005/Atom"}


def parse_chrome_atom(src: dict, fetch_cfg: dict, result: SourceResult, now_iso: str):
    """Chrome Releases blog (Blogger Atom feed), Stable desktop posts only."""
    opts = src.get("options", {})
    raw = fetch(src["url"], fetch_cfg, result).content
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        raise FetchError("unparseable feed")
    for entry in root.findall("a:entry", ATOM):
        title = (entry.findtext("a:title", "", ATOM) or "").strip()
        cats = {c.get("term") for c in entry.findall("a:category", ATOM)}
        if opts["category"] not in cats or opts["title_contains"] not in title:
            continue
        text = " ".join(re.sub(r"<[^>]+>", " ", entry.findtext("a:content", "", ATOM) or "").split())
        text = text.replace("&nbsp;", " ")
        # Point releases: "has been updated to 157.0.8103.78/.79 for Windows and Mac"
        # Major promotions: "Chrome 158.0.8127.36 (Linux) 158.0.8127.36/.37 Windows/Mac"
        m = (re.search(r"updated to (\d+(?:\.\d+){3})(/\.\d+)?", text)
             or re.search(r"(\d+(?:\.\d+){3})(/\.\d+)?\s+(?:for\s+)?Windows/Mac", text))
        if not m:
            result.notes.append(f"{result.name}: no version found in '{title}'")
            continue
        version = m.group(1) + (m.group(2) or "")
        sevs = re.findall(r"\]\s*(Critical|High|Medium|Low)\s+CVE-\d{4}-\d+", text)
        sev = max(sevs, key=severity_rank) if sevs else NOT_STATED
        n_crit = sum(1 for s in sevs if s == "Critical")
        link = next((l.get("href") for l in entry.findall("a:link", ATOM) if l.get("rel") == "alternate"), src["url"])
        if not str(link).startswith("https://chromereleases.googleblog.com/"):
            link = "https://chromereleases.googleblog.com/"
        published = (entry.findtext("a:published", "", ATOM) or "")[:10]
        note = f"{len(sevs)} security fixes, {n_crit} Critical" if sevs else "No security fixes listed"
        result.records.append(Record(
            source=src["name"], product=src["product"], name=f"Stable {version}",
            release_date=published, severity=sev, source_url=link, retrieved=now_iso,
            key=f"chrome:{version}", note=note))
        if len(result.records) >= int(opts.get("max_items", 10)):
            break


PARSERS = {
    "msrc_cvrf": parse_msrc_cvrf,
    "apple_table": parse_apple_table,
    "chrome_atom": parse_chrome_atom,
}


def check_source(src: dict, fetch_cfg: dict) -> SourceResult:
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = SourceResult(name=src["name"], product=src["product"], url=src["url"])
    parser = PARSERS.get(src.get("parser"))
    if parser is None:
        result.status, result.reason = "FAILED", f"unknown parser '{src.get('parser')}'"
        return result
    try:
        parser(src, fetch_cfg, result, now_iso)
        if not result.records:
            result.status, result.reason = "FAILED", "no data found"
    except FetchError as exc:
        result.status, result.reason, result.records = "FAILED", exc.reason, []
    except (ValueError, KeyError, TypeError) as exc:
        result.status, result.reason, result.records = "FAILED", f"unparseable data ({type(exc).__name__})", []
    if result.status == "FAILED":
        result.notes.append(f"{result.name}: FAILED - {result.reason}")
    return result
