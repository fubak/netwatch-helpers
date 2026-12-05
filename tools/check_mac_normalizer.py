#!/usr/bin/env python3
"""Fail when a second MAC normalizer shows up.

nw.normalize_mac is the only one. alertd.norm_mac was copied in c266168 and
disagreed: it rejected short octets (0:1a:2b:3:4:5) and accepted compact
aabbccddeeff, while normalize_mac (40adc5a) did the opposite. Call
nw.normalize_mac.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PAT = re.compile(r"^\s*def (?:norm_mac|normalize_mac)\b|^MAC_ANY\s*=", re.M)


def main():
    hits = []
    for path in sorted((ROOT / "helpers").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for m in PAT.finditer(text):
            line = text[:m.start()].count("\n") + 1
            if path.name == "nw_common.py" and m.group(0).lstrip().startswith("def normalize_mac"):
                continue
            hits.append(f"{path.relative_to(ROOT)}:{line}: {m.group(0).strip()}")
    if hits:
        print("MAC parsing lives in nw.normalize_mac. A second copy disagrees on short "
              "octets (0:1a:2b:3:4:5) and compact form (aabbccddeeff), as alertd.norm_mac "
              "did after c266168. Delete the copy and call nw.normalize_mac:")
        print("\n".join(hits))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
