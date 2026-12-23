#!/usr/bin/env python3
"""Print each result in the SARIF files named on the command line, for `make codeql`.

One line per result: file:line, rule id, message. Exits 1 when there is any result.
"""

import json
import sys


def results(path):
    with open(path, encoding="utf-8") as sarif:
        for run in json.load(sarif)["runs"]:
            for result in run.get("results", []):
                where = result["locations"][0]["physicalLocation"]
                line = where.get("region", {}).get("startLine", 0)
                yield (
                    f"{where['artifactLocation']['uri']}:{line}",
                    result["ruleId"],
                    " ".join(result["message"]["text"].split()),
                )


def main(paths):
    found = sorted(found for path in paths for found in results(path))
    for location, rule, message in found:
        print(f"{location}  {rule}  {message}")
    if found:
        print(f"FAIL: {len(found)} CodeQL results.")
        return 1
    print("OK: no CodeQL results.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
