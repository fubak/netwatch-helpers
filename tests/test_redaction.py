"""Harmless UniFi fields survive redaction. Real secrets do not.

The v1.0 pattern in 40adc5a (passphrase|...|^key$|_key$|...|session) dropped
{"key": "mgmt"}, site_key, and session_timeout. nw.redact keeps those and
still drops password, x_passphrase, wpa_psk, api_key, and session.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "helpers"))

import nw_common as nw  # noqa: E402


class Redaction(unittest.TestCase):
    def test_checker_rejects_broad_key_patterns(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "check_redaction.py")],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_harmless_keys_survive_and_secrets_drop(self):
        out = nw.redact({
            "key": "mgmt",
            "site_key": "abc",
            "session_timeout": 3600,
            "ssid": "home",
            "name": "ap",
            "password": "p",
            "x_passphrase": "w",
            "wpa_psk": "k",
            "api_key": "a",
            "session": "s",
        })
        self.assertEqual(out, {
            "key": "mgmt",
            "site_key": "abc",
            "session_timeout": 3600,
            "ssid": "home",
            "name": "ap",
        })

    def test_nested_secret_still_drops(self):
        out = nw.redact({"wlan": [{"name": "iot", "x_passphrase": "secret"}]})
        self.assertEqual(out, {"wlan": [{"name": "iot"}]})


if __name__ == "__main__":
    unittest.main()
