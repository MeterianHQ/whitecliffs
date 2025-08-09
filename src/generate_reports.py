import argparse
import csv
import os
import re
import sys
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


# -------------------- URL ID inference helpers --------------------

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


def collect_security_from_full(full: Dict[str, Any]) -> tuple[Set[str], Set[str]]:
    """
    Collect:
      - CVE/IDs: from SECURITY advices only, excluding severity SUGGEST/NONE.
        Prefer advice.cve; else infer from links:
          * https://osv.dev/vulnerability/<identifier>  -> <identifier>
          * https://github.com/advisories/<identifier>  -> <identifier>
        If still none and advice.source contains 'MLW', add 'MALWARE'.
      - Insecure components: dependency.library.name for any report with at least
        one qualifying SECURITY advice.
    Only 'javascript' assessments are considered.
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
            has_qualifying_security = False

            for adv in advices:
                if str(adv.get("type", "")).upper() != "SECURITY":
                    continue
                severity = str(adv.get("severity", "")).upper()
                if severity in {"SUGGEST", "NONE"}:
                    continue  # skip low severity

                has_qualifying_security = True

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

            if has_qualifying_security:
                dep = rep.get("dependency") or {}
                lib = dep.get("library") or {}
                name = lib.get("name")
                if name:
                    comps.add(str(name))

    return cves, comps


# -------------------- Transform --------------------

def transform_with_full(
    session: requests.Session,
    base_url: str,
    items: List[Dict[str, Any]],
    limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Returns list of rows with sets for cves/components:
      { uuid, name, datetime, cves_set, components_set }
    """
    rows: List[Dict[str, Any]] = []
    processed = 0

    for it in items:
        if not is_javascript_project(it.get("languages", [])):
            continue
        uuid = it.get("uuid") or ""
        name = it.get("name") or ""
        dt = to_iso_datetime_utc(it.get("timestamp"))
        branch = it.get("branch")

        cves: Set[str] = set()
        comps: Set[str] = set()
        if uuid:
            full = fetch_full_report_v1(session, base_url, uuid, branch)
            if full:
                cves, comps = collect_security_from_full(full)

        rows.append(
            {
                "uuid": uuid,
                "name": name,
                "datetime": dt,
                "cves_set": cves,
                "components_set": comps,
            }
        )
        processed += 1
        if limit is not None and limit > 0 and processed >= limit:
            break

    return rows


# -------------------- CSV writers (presence matrices) --------------------

def write_presence_matrix(
    rows: List[Dict[str, Any]],
    headers_items: List[str],
    out_path: str,
    item_key: str,  # "cves_set" or "components_set"
) -> None:
    base = ["uuid", "name", "datetime"]
    fieldnames = base + headers_items

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            row = {"uuid": r["uuid"], "name": r["name"], "datetime": r["datetime"]}
            present: Set[str] = r[item_key]
            for h in headers_items:
                if h in present:
                    row[h] = "1"
            w.writerow(row)


def write_two_matrices(
    rows: List[Dict[str, Any]],
    cves_path: str,
    components_path: str,
) -> None:
    # Gather unique headers
    all_cves: Set[str] = set()
    all_components: Set[str] = set()
    for r in rows:
        all_cves.update(r["cves_set"])
        all_components.update(r["components_set"])

    # Stable ordering
    cve_headers = sorted(all_cves)
    comp_headers = sorted(all_components)

    write_presence_matrix(rows, cve_headers, cves_path, "cves_set")
    write_presence_matrix(rows, comp_headers, components_path, "components_set")


# -------------------- CLI --------------------

def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="Two CSV matrices from Meterian: CVEs and insecure components (JS only)."
    )
    parser.add_argument("--base-url", default="https://www.meterian.io", help="API base URL")
    parser.add_argument("--since-days-ago", type=int, default=90, help="Look back window (days)")
    parser.add_argument("--nocache", action="store_true", help="Use nocache=true on v2 list")
    parser.add_argument("--limit", type=int, help="Analyze only the first N JavaScript projects")

    # Output options:
    parser.add_argument("--out-prefix", help="Prefix for outputs (produces <prefix>_cves.csv and <prefix>_components.csv)")
    parser.add_argument("--out-cves", help="Explicit path for the CVE matrix CSV")
    parser.add_argument("--out-components", help="Explicit path for the components matrix CSV")
    # Back-compat: treat --out as a prefix if provided
    parser.add_argument("--out", help="(Deprecated) Treated as prefix to generate two files")

    args = parser.parse_args(argv)

    # Determine output paths
    prefix = args.out_prefix
    if not prefix and args.out:
        p = args.out
        prefix = p[:-4] if p.lower().endswith(".csv") else p
    if not args.out_cves or not args.out_components:
        # Only fill from prefix if explicit paths not both given
        if not prefix:
            prefix = "reports"
    cves_path = args.out_cves or f"{prefix}_cves.csv"
    components_path = args.out_components or f"{prefix}_components.csv"

    token = os.environ.get("METERIAN_API_TOKEN")
    session = build_session(token)

    try:
        v2_items = fetch_reports_v2(session, args.base_url, args.since_days_ago, args.nocache)
        rows = transform_with_full(session, args.base_url, v2_items, limit=args.limit)
        write_two_matrices(rows, cves_path, components_path)
        print(f"Wrote: {cves_path}")
        print(f"Wrote: {components_path}")
    except requests.HTTPError as e:
        body = e.response.text if e.response is not None else ""
        print(f"HTTP error: {e}\n{body}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
