"""End-to-end scanner tests against the loopback mock network.

Starts the deterministic MockNet, runs the real scan() pipeline, and compares
the normalized result against the golden fixture. Also covers ARP/MAC vendor
merge (via a patched ARP table, since loopback exposes no L2) and the
self-host exclusion logic.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mocknet
import normalize as norm
from netrecon.config import load_config
from netrecon.scanner import scan, try_connect

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures")
CONF = os.path.join(FIX, "e2e.conf.json")
GOLDEN = os.path.join(FIX, "expected_scan.json")


class ScanE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.net = mocknet.MockNet()
        cls.net.start()

    @classmethod
    def tearDownClass(cls):
        cls.net.stop()

    def test_scan_matches_golden(self):
        cfg = load_config(CONF)
        data = scan(cfg, quiet=True)
        got = norm.normalize_scan(data)
        with open(GOLDEN, encoding="utf-8") as fh:
            expected = json.load(fh)
        self.assertEqual(got, expected)

    def test_hosts_discovered(self):
        cfg = load_config(CONF)
        data = scan(cfg, quiet=True)
        hosts = data["hosts"]
        self.assertEqual(set(hosts), {"127.0.0.1", "127.0.0.2"})

    def test_vlan_labels(self):
        cfg = load_config(CONF)
        data = scan(cfg, quiet=True)
        self.assertEqual(data["hosts"]["127.0.0.1"]["vlan"], "900")
        self.assertEqual(data["hosts"]["127.0.0.2"]["vlan"], "901")

    def test_ports_and_banners(self):
        cfg = load_config(CONF)
        data = scan(cfg, quiet=True)
        h1 = data["hosts"]["127.0.0.1"]["open_ports"]
        self.assertEqual(h1["41022"], "SSH-2.0-OpenSSH_fixture")
        self.assertIn("mock-nginx/1.2.3", h1["41080"])
        self.assertIn("Fixture Web One", h1["41080"])
        self.assertEqual(h1["41883"], "")  # silent listener -> empty banner
        # closed probe must not appear
        self.assertNotIn("49999", h1)
        self.assertNotIn("49999", data["hosts"]["127.0.0.2"]["open_ports"])

    def test_icmp_ttl_os_hint(self):
        cfg = load_config(CONF)
        data = scan(cfg, quiet=True)
        for ip, h in data["hosts"].items():
            self.assertTrue(h["icmp"])
            self.assertEqual(h["ttl"], 64)
            self.assertEqual(h["os_hint"], "Linux/Unix/Android (ttl<=64)")

    def test_arp_mac_vendor_merge(self):
        """ARP table (normally hidden on loopback) must resolve vendors from
        the fixture OUI DB and surface ARP-only silent hosts."""
        cfg = load_config(CONF)
        fake_arp = {
            "127.0.0.1": "bc:24:11:71:a7:bf",   # -> Proxmox (fixture OUI)
            "127.0.0.2": "e8:31:cd:12:34:56",   # -> Espressif (fixture OUI)
        }
        with mock.patch("netrecon.scanner.capture_arp", return_value=fake_arp):
            data = scan(cfg, quiet=True)
        hosts = data["hosts"]
        self.assertEqual(hosts["127.0.0.1"]["vendor"], "Proxmox Server Solutions GmbH")
        self.assertEqual(hosts["127.0.0.1"]["mac"], "bc:24:11:71:a7:bf")
        self.assertEqual(hosts["127.0.0.2"]["vendor"], "Espressif Inc.")

    def test_self_host_exclusion(self):
        """A host with an interface on this machine must be dropped from targets."""
        cfg = load_config(CONF)
        from netrecon import scanner as sc
        # Simulate this box holding 127.0.0.1 (it normally holds a LAN IP;
        # here we force the exclusion to prove the mechanism).
        with mock.patch.object(sc, "local_ips", return_value={"127.0.0.1"}):
            data = scan(cfg, quiet=True)
        self.assertNotIn("127.0.0.1", data["hosts"])
        self.assertIn("127.0.0.2", data["hosts"])

    def test_exclude_ips_recorded(self):
        cfg = load_config(CONF)
        data = scan(cfg, quiet=True)
        self.assertIn("192.168.100.126", data["_meta"]["exclude_ips"])  # this box

    def test_invalid_config_port_rejected(self):
        with self.assertRaises(SystemExit):
            scan({"ports": [65536]}, quiet=True)

    def test_invalid_config_subnet_rejected(self):
        with self.assertRaises(SystemExit) as ctx:
            scan({"subnets": [{"cidr": "not-a-cidr"}]}, quiet=True)
        self.assertIn("invalid subnet", str(ctx.exception))

    def test_invalid_timeouts_rejected(self):
        for key in ("connect_timeout", "ping_timeout", "banner_timeout"):
            for value in (-1, 0, float("nan"), float("inf"), "nope"):
                with self.subTest(key=key, value=value):
                    with self.assertRaises(SystemExit):
                        scan({"subnets": [{"cidr": "127.0.0.1/32"}],
                              "ports": [], key: value}, quiet=True)

    def test_invalid_worker_counts_rejected(self):
        for key in ("max_ping_workers", "max_scan_workers", "max_banner_workers"):
            for value in (0, -1, "abc", None, [], True):
                with self.subTest(key=key, value=value):
                    with self.assertRaises(SystemExit) as ctx:
                        scan({"subnets": [{"cidr": "127.0.0.1/32"}],
                              "ports": [], key: value}, quiet=True)
                    self.assertIn(key, str(ctx.exception))

    def test_invalid_http_ports_rejected(self):
        for value in (80, [65536], [0], ["80"], [True], [None]):
            with self.subTest(value=value):
                with self.assertRaises(SystemExit) as ctx:
                    scan({"subnets": [{"cidr": "127.0.0.1/32"}],
                          "ports": [], "http_ports": value}, quiet=True)
                self.assertIn("http_ports", str(ctx.exception))

    def test_try_connect_bad_timeout_is_closed(self):
        self.assertFalse(try_connect("127.0.0.1", 22, -1))

    def test_try_connect_out_of_range_port_is_closed(self):
        self.assertFalse(try_connect("127.0.0.1", 65536, 0.05))

    def test_empty_ports_are_not_replaced_by_defaults(self):
        cfg = {
            "subnets": [{"cidr": "127.0.0.1/32"}],
            "ports": [],
            "http_ports": [],
            "oui_file": os.path.join(FIX, "manuf.txt"),
            "online_oui": False,
        }
        from netrecon import scanner as sc
        with mock.patch.object(sc, "local_ips", return_value=set()), \
                mock.patch.object(sc, "ping_host", return_value=("127.0.0.1", True, 64)), \
                mock.patch.object(sc, "capture_arp", return_value={}):
            data = scan(cfg, quiet=True)
        self.assertEqual(data["_meta"]["ports"], [])
        self.assertEqual(data["hosts"]["127.0.0.1"]["open_ports"], {})

    def test_empty_http_ports_are_passed_through(self):
        cfg = {
            "subnets": [{"cidr": "127.0.0.1/32"}],
            "ports": [80],
            "http_ports": [],
            "oui_file": os.path.join(FIX, "manuf.txt"),
            "online_oui": False,
        }
        from netrecon import scanner as sc
        with mock.patch.object(sc, "local_ips", return_value=set()), \
                mock.patch.object(sc, "ping_host", return_value=("127.0.0.1", True, 64)), \
                mock.patch.object(sc, "try_connect", return_value=True), \
                mock.patch.object(sc, "banner_grab", return_value="") as bg, \
                mock.patch.object(sc, "capture_arp", return_value={}):
            scan(cfg, quiet=True)
        bg.assert_called_once()
        self.assertEqual(bg.call_args.args[3], set())


class _BrokenConnectSocket:
    def __init__(self, *args, **kwargs):
        self.closed = False

    def connect(self, addr):
        raise OSError("no route")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        self.closed = True


class _ResetSocket:
    def __init__(self):
        self.closed = False

    def settimeout(self, timeout):
        pass

    def sendall(self, data):
        raise ConnectionResetError("reset")

    def recv(self, n):
        raise ConnectionResetError("reset")

    def close(self):
        self.closed = True


class TestSocketCleanup(unittest.TestCase):
    def test_local_ips_fallback_socket_closes_on_connect_error(self):
        from netrecon import scanner as sc

        fake = _BrokenConnectSocket()
        with mock.patch.object(sc, "subprocess") as sp, \
                mock.patch.object(sc.socket, "socket", return_value=fake):
            sp.run.side_effect = RuntimeError
            self.assertEqual(sc.local_ips(), set())
        self.assertTrue(fake.closed)

    def test_banner_grab_closes_socket_on_sendall_error(self):
        from netrecon import scanner as sc

        fake = _ResetSocket()
        with mock.patch.object(sc.socket, "create_connection", return_value=fake):
            self.assertEqual(sc.banner_grab("127.0.0.1", 41080, 0.2, {41080}), "")
        self.assertTrue(fake.closed)

    def test_banner_grab_closes_socket_on_recv_error(self):
        from netrecon import scanner as sc

        fake = _ResetSocket()
        with mock.patch.object(sc.socket, "create_connection", return_value=fake):
            self.assertEqual(sc.banner_grab("127.0.0.1", 41022, 0.2, set()), "")
        self.assertTrue(fake.closed)


if __name__ == "__main__":
    unittest.main()
