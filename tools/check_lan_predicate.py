#!/usr/bin/env python3
"""Fail when a helper uses ipaddress.is_private as a LAN decision.

is_private is true for documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32) and for loopback. suggest_scope stopped using it
in 40adc5a. Call nw.on_lan instead.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPERS = ROOT / "helpers"
PAT = re.compile(r"\.is_private\b")


def main():
    hits = []
    for path in sorted(HELPERS.glob("*.py")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if PAT.search(line):
                hits.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()}")
    if hits:
        print("is_private treats documentation ranges (192.0.2.0/24, 198.51.100.0/24, "
              "203.0.113.0/24, 2001:db8::/32) and loopback as private. Use nw.on_lan "
              "(40adc5a fixed suggest_scope and left the other call sites):")
        print("\n".join(hits))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
