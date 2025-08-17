import argparse
import csv
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import quote

import requests


# -------------------- Console helpers --------------------

def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)

def progress_line(text: str):
    if sys.stderr.isatty():
        eprint("\r\033[K" + text, end="", flush=True)
    else:
        eprint(text)

def progress_done_line(text: str = ""):
    if sys.stderr.isatty():
        eprint("\r\033[K" + text, flush=True)
    else:
        eprint(text, flush=True)


# -------------------- HTTP/session --------------------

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


# -------------------- v2 list --------------------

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


# -------------------- URL ID inference --------------------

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


# -------------------- v1 full reports --------------------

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
        eprint(f"[warn] Full report failed for {project_uuid}: {e}\n{body}")
        return None
    except Exception as e:
        eprint(f"[warn] Full report failed for {project_uuid}: {e}")
        return None


# -------------------- Extract: security --------------------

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
                    continue  # low severity -> skip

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


# -------------------- Extract: licensing components --------------------

def collect_licensing_components(full: Dict[str, Any]) -> tuple[Set[str], Set[str]]:
    """
    Returns:
      - all_names: every JS licensing component name found
      - known_invalid: subset where result.licenses == [] (skip validation)
    """
    all_names: Set[str] = set()
    known_invalid: Set[str] = set()

    licensing = full.get("licensing") or {}
    reports = licensing.get("reports") or []
    for rep in reports:
        if str(rep.get("language", "")).lower() != "javascript":
            continue
        for res in (rep.get("results") or []):
            lib = (res.get("library") or {})
            name = lib.get("name")
            if not name:
                continue
            all_names.add(str(name))

            lic_list = res.get("licenses", None)
            if isinstance(lic_list, list) and len(lic_list) == 0:
                # Optimization: empty licenses => definitely invalid
                known_invalid.add(str(name))

    return all_names, known_invalid


# -------------------- Disk-backed validation cache --------------------

class ValidationCache:
    """
    Simple JSON file cache: { "<name>": true|false }.
    Loads on init, and can be saved atomically. Case-sensitive keys.
    """

    def __init__(self, path: str):
        self.path = path
        self.map: Dict[str, bool] = {}
        self.dirty = False
        self._load()

    def _load(self):
        if not self.path:
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.map = {str(k): bool(v) for k, v in data.items()}
        except FileNotFoundError:
            self.map = {}
        except Exception as e:
            eprint(f"[warn] Could not read cache '{self.path}': {e}")
            self.map = {}

    def get(self, name: str) -> Optional[bool]:
        return self.map.get(name)

    def set(self, name: str, value: bool):
        if self.map.get(name) != value:
            self.map[name] = value
            self.dirty = True

    def save(self, force: bool = False):
        if not self.path:
            return
        if not self.dirty and not force:
            return
        tmp = self.path + ".tmp"
        try:
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.map, f, ensure_ascii=False, sort_keys=True, indent=0)
            os.replace(tmp, self.path)  # atomic on same FS
            self.dirty = False
        except Exception as e:
            eprint(f"[warn] Failed to write cache '{self.path}': {e}")


# -------------------- Validation (uses cache, text/plain) --------------------

def _sanitize_for_validation(name: str) -> str:
    # Remove all whitespace (spaces, tabs, newlines, carriage returns, etc.)
    cleaned = re.sub(r"\s+", "", name)
    # Replace "/" with "|" for the validation API path
    return cleaned.replace("/", "|")

def is_valid_component(
    session: requests.Session,
    validation_base_url: str,
    name: str,
    cache: ValidationCache,
) -> bool:
    cached = cache.get(name)
    if cached is not None:
        return cached

    api_name = _sanitize_for_validation(name)      # <-- new
    url = f"{validation_base_url.rstrip('/')}/api/v1/components/javascript/{quote(api_name)}/0/registryWebUrl"
    try:
        r = session.get(url, headers={"accept": "text/plain"}, timeout=60)
        if r.status_code == 404:
            ok = False
        elif 200 <= r.status_code < 300:
            ok = True
        else:
            eprint(f"[warn] Validation HTTP {r.status_code} for component '{name}'")
            ok = False
    except requests.RequestException as e:
        eprint(f"[warn] Validation error for component '{name}': {e}")
        ok = False

    cache.set(name, ok)  # cache under the ORIGINAL name
    return ok


def validate_component_names(
    session: requests.Session,
    validation_base_url: str,
    names: Set[str],
    cache: ValidationCache,
) -> Set[str]:
    """Validate a set of names (quiet; cached)."""
    valid: Set[str] = set()
    for n in names:
        if is_valid_component(session, validation_base_url, n, cache):
            valid.add(n)
    return valid


# -------------------- Transform (validates licensing per project and SAVES CACHE) --------------------

def transform_with_full(
    session: requests.Session,
    base_url: str,
    validation_base_url: str,
    items: List[Dict[str, Any]],
    cache: ValidationCache,
) -> List[Dict[str, Any]]:
    """
    Returns rows with sets already validated for licensing:
      { uuid, name, datetime, cves_set, components_set, licensing_components_set }
    Saves the validation cache to disk after each project.
    """
    rows: List[Dict[str, Any]] = []
    total = len(items)
    processed_names: Set[str] = set()  # NEW: track processed names

    for idx, it in enumerate(items, 1):
        uuid = it.get("uuid") or ""
        name = it.get("name") or ""
        dt = to_iso_datetime_utc(it.get("timestamp"))
        branch = it.get("branch")

        # NEW: skip if name is empty
        if not name:
            progress_done_line(f"[{idx}/{total}] {uuid}  → empty name, skipped")
            cache.save()
            continue

        # NEW: skip duplicates by name
        if name in processed_names:
            progress_done_line(f"[{idx}/{total}] {name}  → duplicate name, skipped")
            cache.save()
            continue
        processed_names.add(name)

        progress_line(f"[{idx}/{total}] Processing full report for {uuid}...")

        cves: Set[str] = set()
        comps: Set[str] = set()
        lic_comps_all: Set[str] = set()
        lic_comps_valid: Set[str] = set()

        full = fetch_full_report_v1(session, base_url, uuid, branch) if uuid else None
        if full:
            cves, comps = collect_security_from_full(full)

            # NEW: get all names + those known invalid due to empty licenses
            lic_comps_all, lic_known_invalid = collect_licensing_components(full)

            lic_comps_valid: Set[str] = set()
            if lic_comps_all:
                # Validate only the ones NOT already known invalid
                to_validate = lic_comps_all - lic_known_invalid
                if to_validate:
                    lic_comps_valid = validate_component_names(session, validation_base_url, to_validate, cache)

            # Persist cache AFTER this project's validations
            cache.save()  # unchanged

        progress_done_line(
            f"[{idx}/{total}] {name or uuid}  →  CVEs:{len(cves)}  insecure:{len(comps)}  "
            f"licensing:{len(lic_comps_valid)}/{len(lic_comps_all)} valid (skipped {len(lic_known_invalid)} empty-licenses)"
        )

        rows.append(
            {
                "uuid": uuid,
                "name": name,
                "datetime": dt,
                "cves_set": cves,
                "components_set": comps,
                "licensing_components_set": lic_comps_valid,  # already validated per project
            }
        )

    return rows


# -------------------- CSV writers (presence matrices) --------------------

def write_presence_matrix(
    rows: List[Dict[str, Any]],
    headers_items: List[str],
    out_path: str,
    item_key: str,  # "cves_set" | "components_set" | "licensing_components_set"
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

def write_three_matrices(
    rows: List[Dict[str, Any]],
    cves_path: str,
    components_path: str,
    licensing_components_path: str,
) -> None:
    # Headers come from the (already validated) per-row sets
    all_cves: Set[str] = set()
    all_components: Set[str] = set()
    all_licensing_components: Set[str] = set()
    for r in rows:
        all_cves.update(r["cves_set"])
        all_components.update(r["components_set"])
        all_licensing_components.update(r["licensing_components_set"])

    cve_headers = sorted(all_cves)
    comp_headers = sorted(all_components)
    lic_headers = sorted(all_licensing_components)

    eprint("Writing CSV...")
    write_presence_matrix(rows, cve_headers, cves_path, "cves_set")
    write_presence_matrix(rows, comp_headers, components_path, "components_set")
    write_presence_matrix(rows, lic_headers, licensing_components_path, "licensing_components_set")


# -------------------- CLI --------------------

def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="Three CSV matrices from Meterian: CVEs, insecure components, and validated licensing components (JS only)."
    )
    parser.add_argument("--base-url", default="https://www.meterian.io",
                        help="API base URL for /api/v1 and /api/v2")
    parser.add_argument("--validation-base-url", default="https://www.meterian.com",
                        help="Base URL for component validation endpoint (/api/v1/components/javascript/<name>/0/registryWebUrl)")
    parser.add_argument("--since-days-ago", type=int, default=90, help="Look back window (days)")
    parser.add_argument("--nocache", action="store_true", help="Use nocache=true on v2 list")
    parser.add_argument("--limit", type=int, help="Analyze only the first N JavaScript projects")
    parser.add_argument("--cache-file", default=".meterian_validation_cache.json",
                        help="Path to JSON cache for licensing component validation (default: .meterian_validation_cache.json)")

    # Output options:
    parser.add_argument("--out-prefix",
                        help="Prefix for outputs (produces <prefix>_cves.csv, <prefix>_components.csv, <prefix>_licensing_components.csv)")
    parser.add_argument("--out-cves", help="Explicit path for the CVE matrix CSV")
    parser.add_argument("--out-components", help="Explicit path for the insecure components matrix CSV")
    parser.add_argument("--out-licensing", help="Explicit path for the licensing components matrix CSV")
    parser.add_argument("--out", help="(Deprecated) Treated as prefix to generate files")

    args = parser.parse_args(argv)

    # Determine output paths
    prefix = args.out_prefix
    if not prefix and args.out:
        p = args.out
        prefix = p[:-4] if p.lower().endswith(".csv") else p
    if not (args.out_cves and args.out_components and args.out_licensing):
        if not prefix:
            prefix = "reports"
    cves_path = args.out_cves or f"{prefix}_cves.csv"
    components_path = args.out_components or f"{prefix}_vulnerable_components.csv"
    licensing_components_path = args.out_licensing or f"{prefix}_all_components.csv"

    token = os.environ.get("METERIAN_API_TOKEN")
    session = build_session(token)

    # Disk cache
    cache = ValidationCache(args.cache_file)

    try:
        eprint("Fetching v2 report list...")
        v2_items = fetch_reports_v2(session, args.base_url, args.since_days_ago, args.nocache)
        js_items = [it for it in v2_items if is_javascript_project(it.get("languages", []))]
        if args.limit and args.limit > 0:
            js_items = js_items[: args.limit]
        eprint(f"Projects: {len(v2_items)} total  |  {len(js_items)} JavaScript  |  processing {len(js_items)}")

        rows = transform_with_full(session, args.base_url, args.validation_base_url, js_items, cache)

        # Final save (no-op if already clean)
        cache.save()

        # Summaries
        total_cves = len({c for r in rows for c in r["cves_set"]})
        total_comps = len({c for r in rows for c in r["components_set"]})
        total_lic = len({c for r in rows for c in r["licensing_components_set"]})
        eprint(f"Unique: CVE/IDs={total_cves}, insecure components={total_comps}, licensing components(validated)={total_lic}")

        write_three_matrices(rows, cves_path, components_path, licensing_components_path)
        eprint(f"Wrote: {cves_path}")
        eprint(f"Wrote: {components_path}")
        eprint(f"Wrote: {licensing_components_path}")

    except requests.HTTPError as e:
        body = e.response.text if e.response is not None else ""
        print(f"HTTP error: {e}\n{body}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
