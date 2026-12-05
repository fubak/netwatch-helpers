"""LAN membership is RFC1918, ULA, and link-local, not ipaddress.is_private.

40adc5a stopped suggest_scope from treating documentation and loopback as the
home LAN. alertd.private, scope_problems, classify_wan, and the topology WAN
check kept using is_private, so those addresses still counted as LAN.
"""
import ipaddress
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "helpers"))

import alertd  # noqa: E402
import nw_common as nw  # noqa: E402
import preflight  # noqa: E402
import topology  # noqa: E402

NOT_LAN = (
    "192.0.2.1", "198.51.100.1", "203.0.113.1", "127.0.0.1", "0.0.0.1",
    "8.8.8.8", "100.64.0.1", "2001:db8::1", "::1",
)
LAN = (
    "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.10.1", "fe80::1", "fd00::1", "fc00::1",
)


class OnLan(unittest.TestCase):
    def test_checker_rejects_is_private(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "check_lan_predicate.py")],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_documentation_and_loopback_are_outside(self):
        for ip in NOT_LAN:
            self.assertFalse(nw.on_lan(ip), ip)
            self.assertFalse(alertd.private(ip), ip)

    def test_rfc1918_ula_and_link_local_are_lan(self):
        for ip in LAN:
            self.assertTrue(nw.on_lan(ip), ip)
            self.assertTrue(alertd.private(ip), ip)

    def test_documentation_network_is_not_a_scan_target(self):
        net = ipaddress.ip_network("192.0.2.0/24")
        bad = nw.scope_problems(["192.0.2.10"], [net])
        self.assertTrue(bad)
        self.assertNotIn("public address", bad[0])
        self.assertIn("LAN", bad[0])

    def test_real_lan_target_passes_scope(self):
        net = ipaddress.ip_network("192.168.1.0/24")
        self.assertEqual(nw.scope_problems(["192.168.1.20"], [net]), [])

    def test_public_target_still_refused(self):
        net = ipaddress.ip_network("8.8.8.8/32")
        bad = nw.scope_problems(["8.8.8.8"], [net])
        self.assertTrue(bad)

    def test_admin_from_documentation_is_not_a_lan_login(self):
        sev, why = alertd.classify({"kind": "admin", "name": "login", "message": "ok", "src": "198.51.100.4"})
        self.assertEqual(sev, "high")
        self.assertEqual(why, "admin access from outside the LAN")

    def test_admin_from_lan_stays_low(self):
        sev, why = alertd.classify({"kind": "admin", "name": "login", "message": "ok", "src": "192.168.1.20"})
        self.assertEqual((sev, why), ("low", "admin access from the LAN"))

    def test_suggest_scope_still_rejects_documentation_and_loopback(self):
        for ip in ("192.0.2.10", "127.0.0.1"):
            out = nw.suggest_scope(osf="linux", gw_iface=("192.168.1.1", "eth0"), ip=ip, text="",
                                   wsl=False, container=False)
            self.assertEqual(out["suggest"], "", ip)
            self.assertIn("not a private LAN", out["reason"])

    def test_classify_wan_documentation_is_not_double_nat(self):
        self.assertEqual(preflight.classify_wan("192.0.2.1"), "not checked")
        self.assertEqual(preflight.classify_wan("10.1.1.1"), "double-nat")
        self.assertEqual(preflight.classify_wan("100.64.1.1"), "cgnat")
        self.assertEqual(preflight.classify_wan("8.8.8.8"), "public")

    def test_ipv6_documentation_is_not_ula(self):
        self.assertEqual(preflight.ipv6_state(connect=lambda _dst: "2001:db8::5"), "not checked")
        self.assertEqual(preflight.ipv6_state(connect=lambda _dst: "fd12:3456::1"), "private (ULA) only")
        self.assertEqual(preflight.ipv6_state(connect=lambda _dst: "2001:4860:4860::8888"), "global")

    def test_topology_ignores_documentation_wan(self):
        gw = topology.new_node("gw", label="gw", kind="gateway", wan_ip="192.0.2.1")
        recs = topology.recommend({"nodes": [gw], "gateway": "gw", "notes": [], "networks": []})
        self.assertFalse(any("Double NAT" in r.get("title", "") for r in recs))
        lan = topology.new_node("gw", label="gw", kind="gateway", wan_ip="10.1.1.1")
        recs = topology.recommend({"nodes": [lan], "gateway": "gw", "notes": [], "networks": []})
        self.assertTrue(any(r.get("title") == "Double NAT or CGNAT" for r in recs))


if __name__ == "__main__":
    unittest.main()
