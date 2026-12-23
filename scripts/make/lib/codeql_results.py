#!/usr/bin/env python3
"""Fail on CodeQL results that .codeql-allow does not list, for `make codeql`.

Usage: codeql_results.py ALLOWLIST SOURCE_ROOT UPLOAD_DIR SARIF...

An allowlist entry is `<rule id> <path>: <text>`, where text is the flagged line of the
file under SOURCE_ROOT, without its leading and trailing spaces. A result is allowed only
when its rule, path and line text equal an entry, so an entry still matches after the line
moves and stops matching when it changes. Prints each other result as file:line, rule id,
message, and each entry that matched nothing. Exits 1 when a result is not allowed.

Each SARIF file is written again to UPLOAD_DIR, under its own name, without the allowed
results: the files .github/workflows/codeql.yml uploads to GitHub code scanning.
"""

import json
import sys
from pathlib import Path


def allowlist(path):
    with open(path, encoding="utf-8") as f:
        lines = (line.strip() for line in f)
        return {line for line in lines if line and not line.startswith("#")}


def described(result, root):
    where = result["locations"][0]["physicalLocation"]
    uri = where["artifactLocation"]["uri"]
    line = where.get("region", {}).get("startLine", 0)
    source = (root / uri).read_text(encoding="utf-8").splitlines()
    text = source[line - 1].strip() if 0 < line <= len(source) else ""
    return {
        "location": f"{uri}:{line}",
        "entry": f"{result['ruleId']} {uri}: {text}",
        "rule": result["ruleId"],
        "message": " ".join(result["message"]["text"].split()),
    }


def filtered(path, root, allowed, upload):
    """Each result in the SARIF at `path`, after writing it to `upload` without the allowed."""
    with open(path, encoding="utf-8") as f:
        sarif = json.load(f)
    found = []
    for run in sarif["runs"]:
        kept = []
        for result in run.get("results", []):
            one = described(result, root)
            found.append(one)
            if one["entry"] not in allowed:
                kept.append(result)
        run["results"] = kept
    with open(upload / Path(path).name, "w", encoding="utf-8") as f:
        json.dump(sarif, f)
    return found


def main(argv):
    allowed = allowlist(argv[1])
    root, upload = Path(argv[2]), Path(argv[3])
    upload.mkdir(parents=True, exist_ok=True)
    found = sorted(
        (found for path in argv[4:] for found in filtered(path, root, allowed, upload)),
        key=lambda found: found["location"],
    )
    refused = [found for found in found if found["entry"] not in allowed]
    print(f"results: {len(found)}, allowed by {argv[1]}: {len(found) - len(refused)}")
    for result in refused:
        print(f"  {result['location']}  {result['rule']}  {result['message']}")
    stale = sorted(allowed - {result["entry"] for result in found})
    if stale:
        print(f"allowlist lines matching nothing: {len(stale)}")
        for line in stale:
            print(f"  {line}")
    if refused:
        print(f"FAIL: {len(refused)} CodeQL results not in {argv[1]}.")
        return 1
    print(f"OK: no CodeQL result outside {argv[1]}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
