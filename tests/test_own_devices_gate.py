"""Own-devices-only must block the WAN probe and the router login fetch.

bb48eab added an optional --scope-file check and skipped the login page, but
`wan_probe.py --ip WAN --confirmed-by-router` (the command the port-exposure
guide still printed) never looked at scope and probed anyway. v1.3.0's
preflight fetched the login page even when scope_mode was own-devices-only.
"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "helpers"))

import nw_common as nw  # noqa: E402
import preflight  # noqa: E402
import wan_probe  # noqa: E402

OWN = "# netwatch: own-devices-only\n192.168.1.20/32\n"
SUBNET = "192.168.1.0/24\n"


def run_probe(argv):
    called = []
    orig = wan_probe.probe
    wan_probe.probe = lambda ip, port, timeout: called.append(port) or (port, "closed")
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            rc = wan_probe.main(argv)
    finally:
        wan_probe.probe = orig
    return rc, buf.getvalue(), called


class OwnDevicesGate(unittest.TestCase):
    def test_marker_matches_the_shared_constant(self):
        self.assertEqual(wan_probe.OWN_DEVICES_MARKER, nw.OWN_DEVICES_MARKER)

    def test_confirmed_alone_does_not_probe(self):
        rc, out, called = run_probe(["--ip", "8.8.8.8", "--confirmed-by-router"])
        self.assertEqual(rc, 2)
        self.assertIn("--scope-file", out)
        self.assertEqual(called, [])

    def test_own_devices_scope_file_does_not_probe(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "scope.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(OWN)
            rc, out, called = run_probe(["--ip", "8.8.8.8", "--confirmed-by-router", "--scope-file", path])
        self.assertEqual(rc, 2)
        self.assertIn("own-devices-only", out)
        self.assertEqual(called, [])

    def test_subnet_scope_with_confirmation_may_probe(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "scope.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(SUBNET)
            rc, out, called = run_probe(["--ip", "8.8.8.8", "--confirmed-by-router", "--scope-file", path])
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(called), len(wan_probe.PORTS))
        self.assertIn("open_count=0", out)

    def test_upnp_own_devices_does_not_probe(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "latest.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"is_default_gateway": "yes", "external_ip": "8.8.8.8",
                           "checked_at": 1_700_000_000, "scope_mode": "own-devices-only"}, fh)
            rc, out, called = run_probe(["--ip", "8.8.8.8", "--upnp-file", path])
        self.assertEqual(rc, 2)
        self.assertIn("own-devices-only", out)
        self.assertEqual(called, [])

    def test_login_page_skipped_for_own_devices(self):
        d = {"default_gateway": "192.168.1.1", "gateway_vendor": "", "vendor_source": "", "gear_guess": ""}
        with patch.object(preflight.nw, "scope_mode", return_value="own-devices-only"), \
                patch.object(preflight, "login_title", side_effect=AssertionError("fetched the router login page")), \
                patch.object(preflight, "upnp_gateway", return_value={}), \
                patch.object(preflight, "local_network_state", return_value="n/a"):
            preflight.host_checks(d, "linux", "eth0", True)
        self.assertEqual(d["login_title"], "skipped (own-devices-only scope)")

    def test_login_page_still_fetched_for_subnet_scope(self):
        d = {"default_gateway": "192.168.1.1", "gateway_vendor": "", "vendor_source": "", "gear_guess": ""}
        with patch.object(preflight.nw, "scope_mode", return_value="subnet"), \
                patch.object(preflight, "login_title", return_value="Router Login"), \
                patch.object(preflight, "upnp_gateway", return_value={}), \
                patch.object(preflight, "local_network_state", return_value="n/a"):
            preflight.host_checks(d, "linux", "eth0", True)
        self.assertEqual(d["login_title"], "Router Login")


if __name__ == "__main__":
    unittest.main()
