#!/usr/bin/env python3
"""Net Watch external exposure probe. Run from OUTSIDE the home network (the box).

  wan_probe.py --ip WAN_IP --confirmed-by-router --scope-file scope.txt
                                                     WAN IP read from the router's connector this session.
                                                     scope.txt is the scan host's scope file.
  wan_probe.py --ip WAN_IP --upnp-file latest.json   WAN IP from upnp_check.py on the scan host: refused unless
                                                     is_default_gateway=yes, external_ip equals --ip, the
                                                     record is under an hour old, and scope_mode is not
                                                     own-devices-only

A probe needs one of those scope sources. Without it, an ISP or landlord router (own-devices-only) cannot
be told apart from a router the owner runs, so the probe is refused. Own-devices-only is refused either way.

Plain TCP connect to a short list of commonly exposed ports. No payloads, no
login attempts, no service fingerprinting. Only ever point it at the WAN
address the owner's own router reported in this session.
"""
import argparse
import ipaddress
import json
import time
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 443: "https",
    445: "smb", 554: "rtsp-camera", 1194: "openvpn-tcp", 1883: "mqtt",
    3389: "rdp", 5000: "synology-http", 5001: "synology-https", 5900: "vnc",
    7547: "tr-069", 8080: "http-alt", 8123: "home-assistant", 8443: "https-alt",
    8883: "mqtt-tls", 9000: "portainer", 32400: "plex",
}


def probe(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return port, "open"
    except socket.timeout:
        return port, "filtered"
    except OSError:
        return port, "closed"


OWN_DEVICES_MARKER = "# netwatch: own-devices-only"
OWN_DEVICES_REFUSAL = ("REFUSED: own-devices-only scope (ISP or landlord router). The internet address and the router "
                       "belong to your ISP or landlord, so Net Watch does not probe them. Ask them about open ports, "
                       "or switch to whole-network scope if you run the router.")


def scope_file_own_only(path):
    """True when the copied scope.txt carries the own-devices-only marker (unreadable counts as own-only)."""
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return any(l.strip().lower() == OWN_DEVICES_MARKER for l in fh)
    except OSError:
        return True


def upnp_gate(path, ip, now=None, max_age=3600):
    """Empty string when the UPnP record allows probing ip; otherwise the reason."""
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return "UPnP record unreadable"
    if isinstance(rec, dict) and rec.get("scope_mode") == "own-devices-only":
        return OWN_DEVICES_REFUSAL[len("REFUSED: "):]
    if not isinstance(rec, dict) or rec.get("is_default_gateway") != "yes":
        return "the UPnP answer did not come from this host's default gateway (is_default_gateway is not yes)"
    if str(rec.get("external_ip", "")).strip() != ip.strip():
        return "--ip does not match the external_ip the router reported"
    age = (time.time() if now is None else now) - (rec.get("checked_at") or 0)
    if not isinstance(rec.get("checked_at"), int) or age > max_age or age < -300:
        return "UPnP record is older than an hour; run upnp_check.py again"
    return ""


def probe_refusal(scope_file, upnp_file, confirmed, ip, now=None):
    """Empty when a probe may run. Otherwise the full REFUSED line.

    A scope file or a UPnP record is required so own-devices-only can be refused.
    --confirmed-by-router alone does not carry that fact.
    """
    if not scope_file and not upnp_file:
        return ("REFUSED: pass --scope-file (scope.txt from the scan host) or --upnp-file "
                "so an ISP or landlord router (own-devices-only) is never probed")
    if scope_file and scope_file_own_only(scope_file):
        return OWN_DEVICES_REFUSAL
    if upnp_file:
        why = upnp_gate(upnp_file, ip, now=now)
        return ("REFUSED: " + why) if why else ""
    if not confirmed:
        return "REFUSED: confirm the WAN IP from the owner's router first"
    return ""


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--ip", required=True)
    p.add_argument("--confirmed-by-router", action="store_true",
                   help="the owner's router reported this WAN IP this session")
    p.add_argument("--upnp-file", default="", help="upnp/latest.json copied from the scan host")
    p.add_argument("--scope-file", default="", help="scope.txt copied from the scan host (own-devices-only is refused)")
    p.add_argument("--timeout", type=float, default=2.0)
    a = p.parse_args(argv)
    why = probe_refusal(a.scope_file, a.upnp_file, a.confirmed_by_router, a.ip)
    if why:
        print(why)
        return 2
    try:
        ip = ipaddress.ip_address(a.ip)
    except ValueError:
        print("REFUSED: --ip must be a literal IP address (hostnames, including DDNS names, are refused)")
        return 2
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    if ip.version == 4 and ip in cgnat:
        print("REFUSED: CGNAT address; inbound exposure is the ISP's, not testable from here")
        return 2
    if not ip.is_global or ip.is_multicast:
        print("REFUSED: not a public address")
        return 2
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = sorted(ex.map(lambda pt: probe(str(ip), pt, a.timeout), PORTS))
    for port, state in results:
        print(f"{port}\t{PORTS[port]}\t{state}")
    opened = [p for p, s in results if s == "open"]
    print(f"open_count={len(opened)} open={','.join(map(str, opened)) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
