#!/usr/bin/env python3
"""Fail if redaction grows the v1.0 broad key pattern back.

Commit 40adc5a matched ^key$ and _key$, which dropped UniFi setting fields
such as "key": "mgmt" and harmless names such as site_key. The allowlist in
nw_common.SECRET_NAMES is the fix. Do not put ^key$ or _key$ back into a helper.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BANNED = ("^key$", "_key$")


def main():
    hits = []
    for path in sorted((ROOT / "helpers").glob("*.py")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for token in BANNED:
                if token in line:
                    hits.append(f"{path.relative_to(ROOT)}:{n}: contains {token}")
    if hits:
        print("Redaction must not use the broad patterns ^key$ or _key$. Those dropped "
              "UniFi setting key=mgmt and names like site_key (40adc5a). Keep the allowlist "
              "in nw_common.SECRET_NAMES and SECRET_FRAGMENTS, which does not treat key alone as a secret:")
        print("\n".join(hits))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
