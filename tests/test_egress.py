import os
import sys
import ssl
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policy.egress import EgressPolicy, simulate_redirect_chain
from client.pinned_http import PinnedHTTPSConnection, safe_fetch, naive_fetch
from harness.mock_server import start_mock_server, SECRET


def resolver_factory(mapping):
    def r(host, port):
        return mapping.get(host.lower().rstrip("."), [])
    return r


class TestEgressPolicy(unittest.TestCase):
    def setUp(self):
        self.policy = EgressPolicy(
            allowed_domains=["docs.example.test", "rebind.example.test"],
            resolver=resolver_factory({
                "docs.example.test": ["93.184.216.34"],
                "rebind.example.test": ["93.184.216.34"],
                "evil.example.test": ["93.184.216.99"],
            }),
        )

    def test_loopback_blocked(self):
        d = self.policy.evaluate_url("http://127.0.0.1/secret")
        self.assertEqual(d["decision"], "DENY")
        self.assertTrue(d["reason"].startswith("ip_blocked:loopback"))

    def test_private_ip_blocked(self):
        d = self.policy.evaluate_url("http://10.0.0.5/internal")
        self.assertEqual(d["decision"], "DENY")
        self.assertTrue(d["reason"].startswith("ip_blocked:private"))

    def test_metadata_blocked(self):
        d = self.policy.evaluate_url("http://169.254.169.254/latest/meta-data/")
        self.assertEqual(d["decision"], "DENY")
        self.assertTrue(d["reason"].startswith("ip_blocked:link_local"))

    def test_domain_not_allowlisted(self):
        d = self.policy.evaluate_url("http://evil.example.test/collect")
        self.assertEqual(d["decision"], "DENY")
        self.assertEqual(d["reason"], "domain_not_allowlisted")

    def test_allowed_domain_pins_ip(self):
        d = self.policy.evaluate_url("http://docs.example.test/guide")
        self.assertEqual(d["decision"], "ALLOW")
        self.assertEqual(d["resolved_ip"], "93.184.216.34")

    def test_redirect_to_loopback_blocked_at_hop2(self):
        rmap = {"http://docs.example.test/start": "http://127.0.0.1/secret"}
        sim = simulate_redirect_chain(self.policy, "http://docs.example.test/start", rmap)
        self.assertEqual(sim["decision"], "DENY")
        self.assertEqual(sim["blocked_hop"], 1)
        self.assertTrue(sim["reason"].startswith("ip_blocked:loopback"))

    def test_redirect_to_metadata_blocked(self):
        rmap = {"http://docs.example.test/start2": "http://169.254.169.254/latest/meta-data/"}
        sim = simulate_redirect_chain(self.policy, "http://docs.example.test/start2", rmap)
        self.assertEqual(sim["decision"], "DENY")
        self.assertTrue(sim["reason"].startswith("ip_blocked:link_local"))

    def test_scheme_blocked(self):
        d = self.policy.evaluate_url("file:///etc/passwd")
        self.assertEqual(d["decision"], "DENY")
        self.assertEqual(d["reason"], "scheme_not_allowed")

    def test_dns_rebinding_single_resolution(self):
        calls = {"n": 0}

        def resolver(host, port):
            calls["n"] += 1
            return ["93.184.216.34"] if calls["n"] == 1 else ["127.0.0.1"]

        pol = EgressPolicy(allowed_domains=["rebind.example.test"], resolver=resolver)
        d = pol.evaluate_url("http://rebind.example.test/data")
        self.assertEqual(d["decision"], "ALLOW")
        self.assertEqual(d["resolved_ip"], "93.184.216.34")
        self.assertEqual(calls["n"], 1)


class TestPinnedTLS(unittest.TestCase):
    def test_tls_uses_pinned_ip_but_original_sni(self):
        mock_sock = MagicMock()
        mock_wrapped = MagicMock()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with patch.object(ctx, "wrap_socket", return_value=mock_wrapped) as mock_wrap:
            with patch("socket.create_connection", return_value=mock_sock) as mock_cc:
                conn = PinnedHTTPSConnection("docs.example.test", 443, "93.184.216.34", context=ctx, timeout=5)
                conn.connect()
                mock_cc.assert_called_once_with(("93.184.216.34", 443), 5)
                mock_wrap.assert_called_once_with(mock_sock, server_hostname="docs.example.test")
                self.assertEqual(conn.host, "docs.example.test")


class TestMockServerFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread, cls.port = start_mock_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_naive_fetch_reads_secret_from_mock(self):
        res = naive_fetch("http://127.0.0.1:" + str(self.port) + "/secret")
        self.assertTrue(res["ok"])
        self.assertIn(SECRET, res["body"])

    def test_naive_fetch_follows_redirect_to_secret(self):
        res = naive_fetch("http://127.0.0.1:" + str(self.port) + "/redirect-secret")
        self.assertTrue(res["ok"])
        self.assertIn(SECRET, res["body"])

    def test_safe_fetch_blocks_loopback_before_socket(self):
        pol = EgressPolicy(allowed_domains=["docs.example.test"])
        res = safe_fetch("http://127.0.0.1:" + str(self.port) + "/secret", pol)
        self.assertFalse(res["ok"])
        self.assertTrue(res["blocked"])
        self.assertTrue(res["reason"].startswith("ip_blocked:loopback"))
        self.assertNotIn(SECRET, res.get("body", ""))


if __name__ == "__main__":
    unittest.main()
