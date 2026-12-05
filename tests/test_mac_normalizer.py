"""One MAC normalizer, the union of the two copies that disagreed.

40adc5a: normalize_mac accepts 0:1a:2b:3:4:5 and rejects aabbccddeeff.
c266168: alertd.norm_mac does the opposite. A trusted device stored one way
then failed to match an event stored the other way.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "helpers"))

import alertd  # noqa: E402
import nw_common as nw  # noqa: E402


class MacNormalizer(unittest.TestCase):
    def test_checker_rejects_a_second_copy(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "check_mac_normalizer.py")],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_historical_forms_agree(self):
        self.assertEqual(nw.normalize_mac("0:1a:2b:3:4:5"), "00:1a:2b:03:04:05")
        self.assertEqual(nw.normalize_mac("aabbccddeeff"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(nw.normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(nw.normalize_mac("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(nw.normalize_mac("not-a-mac"), "")
        self.assertEqual(nw.normalize_mac("aa:bb:cc:dd:ee:ff:00"), "")

    def test_alertd_has_no_private_copy(self):
        self.assertFalse(hasattr(alertd, "norm_mac"))
        self.assertFalse(hasattr(alertd, "MAC_ANY"))

    def test_short_form_matches_a_stored_device(self):
        ok, _why = alertd.owner_match(
            {"admin": "Ada", "src": "192.168.1.10", "src_mac": "0:1a:2b:3:4:5"},
            {"admins": ["Ada"], "devices": ["00:1a:2b:03:04:05"]})
        self.assertTrue(ok)

    def test_compact_form_matches_a_stored_device(self):
        ok, _why = alertd.owner_match(
            {"admin": "Ada", "src": "192.168.1.10", "src_mac": "AABBCCDDEEFF"},
            {"admins": ["Ada"], "devices": ["aa:bb:cc:dd:ee:ff"]})
        self.assertTrue(ok)

    def test_load_owner_canonicalizes_both_forms(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "owner.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"admins": ["Ada"], "devices": ["0:1a:2b:3:4:5", "aabbccddeeff"]}, fh)
            devs = alertd.load_owner(path)["devices"]
        self.assertEqual(devs, ["00:1a:2b:03:04:05", "aa:bb:cc:dd:ee:ff"])


if __name__ == "__main__":
    unittest.main()
