import argparse
import csv
import os
import sys
import re

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

import requests


# -------------------- Helpers: HTTP/session --------------------

def build_session(token: Optional[str]) -> requests.Session:
    s = requests.Session()
    s.headers.update({"accept": "application/json"})
    if token:
        s.headers.update({"Authorization": f"token {token}"})
    return s


def get_json(session: requests.Session, url: str, params: Optional[dict] = None) -> Any:
    r = session.get(url, params=params, timeout=120)
    r.raise_for_status()
    return r.json()


# -------------------- Fetch v2 list --------------------

def fetch_reports_v2(
    session: requests.Session,
    base_url: str,
    since_days_ago: int,
    nocache: bool,
) -> List[Dict[str, Any]]:
    url = f"{base_url.rstrip('/')}/api/v2/reports"
    params = {"sinceDaysAgo": str(since_days_ago), "nocache": "true" if nocache else "false"}
    data = get_json(session, url, params)
    if not isinstance(data, list):
        raise ValueError("Expected a JSON array from /api/v2/reports.")
    return data


def is_javascript_project(languages: Iterable[Any]) -> bool:
    try:
        return any(str(lang).lower() == "javascript" for lang in (languages or []))
    except Exception:
        return False


def to_iso_datetime_utc(ts: Any) -> str:
    """Convert epoch ms/seconds to ISO datetime (YYYY-MM-DDTHH:MM:SSZ) in UTC."""
    try:
        n = int(ts)
        if n > 10**12:  # ms -> s
            n = n / 1000.0
        return datetime.fromtimestamp(n, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


# -------------------- Fetch v1 full + extract security data --------------------

def fetch_full_report_v1(
    session: requests.Session,
    base_url: str,
    project_uuid: str,
    branch: Optional[str],
) -> Optional[Dict[str, Any]]:
    url = f"{base_url.rstrip('/')}/api/v1/reports/{project_uuid}/full"
    params = {"branch": branch} if branch else None
    try:
        return get_json(session, url, params)
    except requests.HTTPError as e:
        body = e.response.text if e.response is not None else ""
        print(f"[warn] Failed to fetch full report for {project_uuid}: {e}\n{body}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"[warn] Failed to fetch full report for {project_uuid}: {e}", file=sys.stderr)
        return None

OSV_RE = re.compile(r"^https?://osv\.dev/vulnerability/([^/?#]+)", re.IGNORECASE)
GHADV_RE = re.compile(r"^https?://github\.com/advisories/([^/?#]+)", re.IGNORECASE)

def ids_from_links(links: Optional[List[Dict[str, Any]]]) -> Set[str]:
    found: Set[str] = set()
    for link in links or []:
        url = str(link.get("url", "")).strip()
        m = OSV_RE.match(url)
        if m:
            found.add(m.group(1))
        m = GHADV_RE.match(url)
        if m:
            found.add(m.group(1))
    return found

def collect_security_from_full(full: Dict[str, Any]) -> tuple[Set[str], Set[str]]:
    """
    From v1 full report JSON, collect:
      - CVEs: SECURITY advices only, excluding severity SUGGEST/NONE.
        Use advice.cve, else infer from URLs:
          * https://osv.dev/vulnerability/<identifier>  -> <identifier>
          * https://github.com/advisories/<identifier>  -> <identifier>
        If still none and advice.source contains 'MLW', add 'MALWARE'.
      - insecure components: dependency.library.name for any report that has at least
        one qualifying SECURITY advice.
    Only assessments with language 'javascript' are considered.
    """
    cves: Set[str] = set()
    comps: Set[str] = set()

    security = full.get("security") or {}
    assessments = security.get("assessments") or []
    for assess in assessments:
        if str(assess.get("language", "")).lower() != "javascript":
            continue
        for rep in (assess.get("reports") or []):
            advices = rep.get("advices") or []
            has_security_advice = False

            for adv in advices:
                if str(adv.get("type", "")).upper() != "SECURITY":
                    continue
                severity = str(adv.get("severity", "")).upper()
                if severity in {"SUGGEST", "NONE"}:
                    continue  # skip low-severity advisories

                has_security_advice = True

                cve = adv.get("cve")
                if cve:
                    cves.add(str(cve))
                else:
                    ids = ids_from_links(adv.get("links"))
                    if ids:
                        cves.update(ids)
                    else:
                        src = str(adv.get("source", ""))
                        if "MLW" in src.upper():
                            cves.add("MALWARE")

            if has_security_advice:
                dep = rep.get("dependency") or {}
                lib = dep.get("library") or {}
                name = lib.get("name")
                if name:
                    comps.add(str(name))

    return cves, comps


# -------------------- Transform + CSV --------------------

def transform_with_full(
    session: requests.Session,
    base_url: str,
    items: List[Dict[str, Any]],
    limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    processed = 0
    for it in items:
        if not is_javascript_project(it.get("languages", [])):
            continue

        uuid = it.get("uuid")
        name = it.get("name")
        dt = to_iso_datetime_utc(it.get("timestamp"))
        branch = it.get("branch")

        cves: Set[str] = set()
        comps: Set[str] = set()

        if uuid:
            full = fetch_full_report_v1(session, base_url, uuid, branch)
            if full:
                cves, comps = collect_security_from_full(full)

        rows.append({
            "uuid": uuid or "",
            "name": name or "",
            "datetime": dt,
            "cves": ";".join(sorted(cves)),
            "insecure_components": ";".join(sorted(comps)),
        })
        processed += 1
        if limit is not None and limit > 0 and processed >= limit:
            break
    return rows

def write_csv(rows: List[Dict[str, Any]], path: Optional[str]) -> None:
    fieldnames = ["uuid", "name", "datetime", "cves", "insecure_components"]
    f = open(path, "w", newline="", encoding="utf-8") if path else sys.stdout
    close = bool(path)
    try:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})
    finally:
        if close:
            f.close()


# -------------------- CLI --------------------

def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="CSV of JavaScript projects from Meterian (v2 list + v1 full CVEs/components)"
    )
    parser.add_argument("--base-url", default="https://www.meterian.io", help="API base URL")
    parser.add_argument("--since-days-ago", type=int, default=90, help="Look back window (days)")
    parser.add_argument("--nocache", action="store_true", help="Use nocache=true on v2 list")
    parser.add_argument("--out", help="Write CSV to this file (default: stdout)")
    parser.add_argument("--limit", type=int, help="Analyze only the first N JavaScript projects")
    args = parser.parse_args(argv)

    token = os.environ.get("METERIAN_API_TOKEN")
    session = build_session(token)

    try:
        v2_items = fetch_reports_v2(session, args.base_url, args.since_days_ago, args.nocache)
        rows = transform_with_full(session, args.base_url, v2_items, limit=args.limit)
        write_csv(rows, args.out)
    except requests.HTTPError as e:
        body = e.response.text if e.response is not None else ""
        print(f"HTTP error: {e}\n{body}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
