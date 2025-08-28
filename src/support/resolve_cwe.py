#!/usr/bin/env python3
"""
Resolve CWE(s) from Meterian "advices" API for a list of IDs,
and enrich each CWE with its Name via Meterian's CWE endpoint.

- Single base URL is used for BOTH endpoints (default: https://www.meterian.io).
  If your org uses .com, pass: --base-url https://www.meterian.com

Outputs:
  Default (non-condensed): CSV -> id,cwes,count,cwe_names
  Condensed (--condensed): CSV -> id,cwe,cwe_name

Auth:
  - Meterian token from env var METERIAN_API_TOKEN
    (sent as: Authorization: token <value>)

Endpoints:
  - {base}/api/v1/advices/{language}?text=<ID>
  - {base}/api/v1/vulns/cwe/{number}
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import sys
from typing import Iterable, List, Dict, Any, Set, Optional
from collections import Counter

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

DEFAULT_BASE_URL = "https://www.meterian.io"  # set to https://www.meterian.com if preferred
DEFAULT_LANGUAGE = "javascript"
TIMEOUT_SECONDS = 20

# Cache for CWE names, keyed by normalized "CWE-###"
_CWE_NAME_CACHE: Dict[str, str] = {}

# normalize inputs like "cwe-400", "CWE-400", "400" -> "CWE-400" and number "400"
_CWE_NUM_RE = re.compile(r"(?:CWE-)?(\d+)$", re.IGNORECASE)


def _normalize_cwe(cwe_code: str) -> Optional[str]:
    if not cwe_code:
        return None
    m = _CWE_NUM_RE.search(cwe_code.strip())
    if not m:
        return None
    return f"CWE-{int(m.group(1))}"


def _cwe_number(cwe_code: str) -> Optional[str]:
    m = _CWE_NUM_RE.search(cwe_code.strip()) if cwe_code else None
    return m.group(1) if m else None


def make_meterian_session(token: str) -> requests.Session:
    """Session for Meterian (includes Authorization header)."""
    session = requests.Session()
    session.headers.update(
        {
            "Authorization": f"token {token}",
            "Accept": "application/json",
            "User-Agent": "meterian-cwe-resolver/2.2",
        }
    )
    retry = Retry(
        total=5,
        read=5,
        connect=5,
        backoff_factor=1.0,
        status_forcelist=[429, 500, 502, 503, 504],
    )
    if hasattr(retry, "allowed_methods"):
        retry.allowed_methods = frozenset(["GET"])   # urllib3 >= 1.26
    elif hasattr(retry, "method_whitelist"):
        retry.method_whitelist = frozenset(["GET"])  # urllib3 <= 1.25
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def read_ids(path: str) -> List[str]:
    ids: List[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            ids.append(stripped)
    return ids


def fetch_advices_for_id(
    session: requests.Session,
    base_url: str,
    language: str,
    id_text: str,
) -> List[Dict[str, Any]]:
    url = f"{base_url.rstrip('/')}/api/v1/advices/{language}"
    resp = session.get(url, params={"text": id_text}, timeout=TIMEOUT_SECONDS)
    if resp.status_code != 200:
        raise requests.HTTPError(
            f"HTTP {resp.status_code} for ID '{id_text}': {resp.text[:200]}"
        )
    data = resp.json()
    if not isinstance(data, list):
        raise ValueError("API response is not a list")
    return data


def extract_cwes(advice_items: Iterable[Dict[str, Any]]) -> List[str]:
    cwes: Set[str] = set()
    for item in advice_items:
        cwe = item.get("cwe")
        if cwe:
            norm = _normalize_cwe(str(cwe))
            if norm:
                cwes.add(norm)
    return sorted(cwes)


def select_condensed_cwe(advice_items: Iterable[Dict[str, Any]]) -> Optional[str]:
    order: List[str] = []
    for item in advice_items:
        cwe = item.get("cwe")
        if cwe:
            norm = _normalize_cwe(str(cwe))
            if norm:
                order.append(norm)
    if not order:
        return None
    counts = Counter(order)
    top = max(counts.values())
    for cwe in order:  # tie-break by first seen
        if counts[cwe] == top:
            return cwe
    return None


def fetch_cwe_name(
    session: requests.Session,
    base_url: str,
    cwe_code: str,
) -> str:
    """
    Query Meterian CWE endpoint to get the CWE 'name'.
      GET {base}/api/v1/vulns/cwe/{number}
    Returns "" if not found or on error.
    """
    norm = _normalize_cwe(cwe_code)
    if not norm:
        return ""
    if norm in _CWE_NAME_CACHE:
        return _CWE_NAME_CACHE[norm]

    num = _cwe_number(norm)
    if not num:
        _CWE_NAME_CACHE[norm] = ""
        return ""

    url = f"{base_url.rstrip('/')}/api/v1/vulns/cwe/{num}"
    try:
        resp = session.get(url, timeout=TIMEOUT_SECONDS)
        if resp.status_code != 200:
            _CWE_NAME_CACHE[norm] = ""
            return ""
        data = resp.json()
        name = data.get("name") if isinstance(data, dict) else ""
        name = (name or "").strip()
        _CWE_NAME_CACHE[norm] = name
        return name
    except Exception:
        _CWE_NAME_CACHE[norm] = ""
        return ""


def write_csv(rows: Iterable[Dict[str, Any]], out_file: Optional[str], condensed: bool) -> None:
    if condensed:
        fieldnames = ["id", "cwe", "cwe_name"]
    else:
        fieldnames = ["id", "cwes", "count", "cwe_names"]

    out_stream = open(out_file, "w", newline="", encoding="utf-8") if out_file else sys.stdout
    close_after = out_stream is not sys.stdout
    try:
        writer = csv.DictWriter(out_stream, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    finally:
        if close_after:
            out_stream.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Resolve CWE(s) from Meterian API and add CWE names (single base URL for all endpoints)."
    )
    parser.add_argument("-i", "--input", required=True, help="Path to file containing IDs (one per line).")
    parser.add_argument("-o", "--output", help="Path to write CSV results. If omitted, prints to stdout.")
    parser.add_argument("-l", "--language", default=DEFAULT_LANGUAGE, help="Language for advices endpoint.")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Meterian base URL (default: https://www.meterian.io).")
    parser.add_argument("--strict", action="store_true", help="Fail immediately on first ID error.")
    parser.add_argument("--condensed", action="store_true", help="Output one CWE per ID (id,cwe,cwe_name).")
    args = parser.parse_args()

    token = os.environ.get("METERIAN_API_TOKEN")
    if not token:
        print("ERROR: METERIAN_API_TOKEN environment variable is not set.", file=sys.stderr)
        return 2

    try:
        ids = read_ids(args.input)
    except FileNotFoundError:
        print(f"ERROR: Input file not found: {args.input}", file=sys.stderr)
        return 2

    if not ids:
        print("No IDs found in input (after skipping blanks/comments). Nothing to do.", file=sys.stderr)
        return 0

    session = make_meterian_session(token)
    results: List[Dict[str, Any]] = []

    for id_text in ids:
        try:
            advice_items = fetch_advices_for_id(session, args.base_url, args.language, id_text)
            if args.condensed:
                one_cwe = select_condensed_cwe(advice_items)
                name = fetch_cwe_name(session, args.base_url, one_cwe or "") if one_cwe else ""
                results.append({"id": id_text, "cwe": one_cwe or "", "cwe_name": name})
            else:
                cwes = extract_cwes(advice_items)
                names = []
                for c in cwes:
                    nm = fetch_cwe_name(session, args.base_url, c)
                    names.append(f"{c}: {nm}" if nm else f"{c}:")
                results.append(
                    {
                        "id": id_text,
                        "cwes": ";".join(cwes) if cwes else "",
                        "count": len(cwes),
                        "cwe_names": "; ".join(names) if names else "",
                    }
                )
        except Exception as e:
            msg = f"ID '{id_text}': {e}"
            if args.strict:
                print(f"ERROR: {msg}", file=sys.stderr)
                return 1
            else:
                print(f"WARNING: {msg}", file=sys.stderr)
                if args.condensed:
                    results.append({"id": id_text, "cwe": "", "cwe_name": ""})
                else:
                    results.append({"id": id_text, "cwes": "", "count": 0, "cwe_names": ""})

    write_csv(results, args.output, condensed=args.condensed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
