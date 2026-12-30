import argparse
import json
import sys
from datetime import date
from pathlib import Path

from .check import check


def main():
    parser = argparse.ArgumentParser(prog="integration_check")
    parser.add_argument("inventory")
    parser.add_argument("--today", type=date.fromisoformat, default=date.today())
    parser.add_argument("--fail-on", choices=("high", "medium"), default="medium")
    args = parser.parse_args()
    try:
        inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
        findings = check(inventory, args.today)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(f"Integrations: {len(inventory['integrations'])}  Findings: {len(findings)}")
    for severity, name, text in findings:
        print(f"  {severity:<6} {name}: {text}")
    return 1 if any(args.fail_on == "medium" or f[0] == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
