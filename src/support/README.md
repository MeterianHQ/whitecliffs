# resolve_cwe.py

A small Python CLI that reads a list of IDs (one per line), queries the **Meterian Advices API** to find CWE codes, and enriches them with the CWE **name** via Meterian’s CWE endpoint. Outputs a CSV.

## Features
- Uses your `METERIAN_API_TOKEN` for authentication.
- Retries on transient HTTP errors.
- Two output modes:
  - **Default:** all unique CWEs per ID.
  - **Condensed (`--condensed`):** a single “best” CWE per ID (most frequent; tie → first seen).
- Adds CWE **name** using `https://www.meterian.com/api/v1/vulns/cwe/{number}`.
- Works on Python **3.8+**.

## Endpoints used
- Advices: `https://www.meterian.io/api/v1/advices/{language}?text=<ID>`
- CWE name: `https://www.meterian.com/api/v1/vulns/cwe/{number}`

## Prerequisites
- Python 3.8+
- `requests` library

Install:
```bash
python3 -m pip install requests
```

## Setup
Export your Meterian API token:

**macOS/Linux**
```bash
export METERIAN_API_TOKEN='your-token'
```

**Windows PowerShell**
```powershell
$env:METERIAN_API_TOKEN = 'your-token'
```

## Input file
Plain text, one ID per line. Blank lines and lines starting with `#` are ignored.

Example `ids.txt`:
```
1bdccf05-de62-3f05-84b8-8915615198ec
another-id
# comment lines are ignored
```

## Usage
Basic:
```bash
python3 resolve_cwe.py -i ids.txt > results.csv
```

Specify an output file:
```bash
python3 resolve_cwe.py -i ids.txt -o results.csv
```

Condensed mode (one CWE per ID):
```bash
python3 resolve_cwe.py -i ids.txt --condensed > condensed.csv
```

Pick language / override base URLs if needed:
```bash
python3 resolve_cwe.py -i ids.txt   -l javascript   --base-url https://www.meterian.io   --cwe-base-url https://www.meterian.com
```

## Output formats

### Default (multi-CWE)
CSV columns: `id,cwes,count,cwe_names`
- `cwes`: semicolon-separated unique CWE codes (e.g., `CWE-79;CWE-89`)
- `count`: number of unique CWEs
- `cwe_names`: semicolon-separated `"CWE-###: Name"` entries

Example:
```
id,cwes,count,cwe_names
1bdc...,CWE-506;CWE-79,2,"CWE-506: Embedded Malicious Code; CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"
```

### Condensed (`--condensed`)
CSV columns: `id,cwe,cwe_name`

Example:
```
id,cwe,cwe_name
1bdc...,CWE-506,Embedded Malicious Code
```

## Options
- `-i, --input` **(required)**: Path to file with IDs.
- `-o, --output`: Write CSV to this path (otherwise prints to stdout).
- `-l, --language`: API language segment for advices (default: `javascript`).
- `--base-url`: Base for advices API (default: `https://www.meterian.io`).
- `--cwe-base-url`: Base for CWE API (default: `https://www.meterian.com`).
- `--condensed`: Output one CWE per ID.
- `--strict`: Stop on first ID error (otherwise continue and leave row blank).

## Exit codes
- `0` success (even if some IDs warn in non-strict mode)
- `1` error when `--strict` and an ID fails
- `2` setup error (missing token, missing input file)

## Notes & tips
- The script caches CWE names in-memory during a run to minimize API calls.
- Both endpoints require the `Authorization: token <METERIAN_API_TOKEN>` header.
- If you use proxies or have split DNS for `.io`/`.com`, adjust `--base-url` and `--cwe-base-url`.
- For large ID lists, consider redirecting stdout to a file to avoid terminal slowdowns.

## Example end-to-end
```bash
export METERIAN_API_TOKEN='your-token'
python3 resolve_cwe.py -i ids.txt --condensed -o condensed.csv
```

You’ll get `condensed.csv` with `id,cwe,cwe_name`.