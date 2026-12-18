"""Unit tests for DNS diagnostics (mocked socket/DNS/HTTP; no live sites)."""

from __future__ import annotations

import socket
import ssl
import struct
import unittest
from unittest.mock import MagicMock, patch

from services.dns_diagnostics import (
    CLASSIFICATION_LOCAL_RESOLVER_FAILURE,
    CLASSIFICATION_MISSING_PUBLIC_DNS,
    DnsDiagnosticConfig,
    DnsDiagnosticService,
    ResolverResult,
    _build_dns_query,
    _parse_dns_answers,
    classify_dns_results,
    diagnostic_https_get,
    query_dns_udp,
    resolve_system,
)


def _encode_name(hostname: str) -> bytes:
    parts = []
    for label in hostname.rstrip(".").split("."):
        raw = label.encode("ascii")
        parts.append(bytes([len(raw)]) + raw)
    parts.append(b"\x00")
    return b"".join(parts)


def _fake_a_response(hostname: str, query_id: int, ip: str, rcode: int = 0) -> bytes:
    header = struct.pack("!HHHHHH", query_id & 0xFFFF, 0x8180 | rcode, 1, 1, 0, 0)
    question = _encode_name(hostname) + struct.pack("!HH", 1, 1)
    answer = (
        _encode_name(hostname)
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + socket.inet_aton(ip)
    )
    return header + question + answer


def _fake_nxdomain(hostname: str, query_id: int) -> bytes:
    header = struct.pack("!HHHHHH", query_id & 0xFFFF, 0x8183, 1, 0, 0, 0)
    question = _encode_name(hostname) + struct.pack("!HH", 1, 1)
    return header + question


class DnsPacketTests(unittest.TestCase):
    def test_build_and_parse_a_record(self):
        query = _build_dns_query("example.test", 1, 0xABCD)
        self.assertGreaterEqual(len(query), 12)
        payload = _fake_a_response("example.test", 0xABCD, "203.0.113.10")
        addrs, rcode = _parse_dns_answers(payload, 0xABCD, 1)
        self.assertEqual(rcode, 0)
        self.assertEqual(addrs, ["203.0.113.10"])


class ClassifyTests(unittest.TestCase):
    def test_local_resolver_failure(self):
        system = ResolverResult(resolver="system", ok=False, error="fail")
        secondary = ResolverResult(
            resolver="udp:1.1.1.1", ok=True, addrs=["203.0.113.1"]
        )
        self.assertEqual(
            classify_dns_results(system, [secondary]),
            CLASSIFICATION_LOCAL_RESOLVER_FAILURE,
        )

    def test_all_nxdomain(self):
        system = ResolverResult(
            resolver="system", ok=False, error="NXDOMAIN", nxdomain=True
        )
        secondary = ResolverResult(
            resolver="udp:1.1.1.1", ok=False, error="NXDOMAIN", nxdomain=True
        )
        self.assertEqual(
            classify_dns_results(system, [secondary]),
            CLASSIFICATION_MISSING_PUBLIC_DNS,
        )


class QueryDnsUdpTests(unittest.TestCase):
    @patch("services.dns_diagnostics.socket.socket")
    def test_udp_a_query_success(self, mock_socket_cls):
        sock = MagicMock()
        mock_socket_cls.return_value = sock

        def sendto(packet, _addr):
            query_id = struct.unpack("!H", packet[:2])[0]
            sock.recvfrom.return_value = (
                _fake_a_response("site.example", query_id, "198.51.100.7"),
                ("1.1.1.1", 53),
            )

        sock.sendto.side_effect = sendto
        result = query_dns_udp("site.example", "1.1.1.1", timeout=1.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.addrs, ["198.51.100.7"])


class DiagnosticHttpsTests(unittest.TestCase):
    @patch("services.dns_diagnostics.ssl.create_default_context")
    @patch("services.dns_diagnostics.socket.create_connection")
    def test_https_preserves_sni_and_verification(
        self, mock_create_connection, mock_create_context
    ):
        context = MagicMock()
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        mock_create_context.return_value = context

        raw_sock = MagicMock()
        mock_create_connection.return_value = raw_sock
        ssock = MagicMock()
        context.wrap_socket.return_value = ssock
        ssock.recv.side_effect = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"",
        ]

        result = diagnostic_https_get(
            "https://app.example/health", "203.0.113.50", timeout=2.0
        )

        mock_create_connection.assert_called_once_with(
            ("203.0.113.50", 443), timeout=2.0
        )
        self.assertTrue(mock_create_context.called)
        kwargs = mock_create_context.call_args.kwargs
        self.assertIn("cafile", kwargs)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        wrap_kwargs = context.wrap_socket.call_args.kwargs
        self.assertEqual(wrap_kwargs.get("server_hostname"), "app.example")
        self.assertTrue(result["ok"])
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["server_hostname"], "app.example")

        sent = ssock.sendall.call_args[0][0].decode("ascii")
        self.assertIn("Host: app.example", sent)
        self.assertIn("GET /health HTTP/1.1", sent)


class DiagnoseCheckFailureTests(unittest.TestCase):
    def setUp(self):
        self.service = DnsDiagnosticService(
            DnsDiagnosticConfig(
                secondary_resolvers=("1.1.1.1", "8.8.8.8"),
                enable_diagnostic_http=True,
                timeout=2.0,
            )
        )

    @patch("services.dns_diagnostics.diagnostic_https_get")
    @patch("services.dns_diagnostics.resolve_via_secondary")
    @patch("services.dns_diagnostics.resolve_system")
    def test_system_fails_secondary_succeeds_monitoring_side(
        self, mock_system, mock_secondary, mock_http
    ):
        mock_system.return_value = ResolverResult(
            resolver="system",
            ok=False,
            error="Name or service not known",
        )
        mock_secondary.side_effect = [
            ResolverResult(
                resolver="udp:1.1.1.1", ok=True, addrs=["203.0.113.9"]
            ),
            ResolverResult(
                resolver="udp:8.8.8.8", ok=True, addrs=["203.0.113.9"]
            ),
        ]
        mock_http.return_value = {
            "ok": True,
            "status_code": 200,
            "error": None,
            "ip": "203.0.113.9",
            "hostname": "monitor.example",
            "server_hostname": "monitor.example",
            "verify_mode": int(ssl.CERT_REQUIRED),
            "check_hostname": True,
        }

        result = self.service.diagnose_check_failure(
            "https://monitor.example/status",
            error_type="dns",
        )

        self.assertFalse(result["system_ok"])
        self.assertEqual(
            result["classification"], CLASSIFICATION_LOCAL_RESOLVER_FAILURE
        )
        self.assertTrue(result["is_monitoring_side_dns_failure"])
        self.assertTrue(result["monitoring_side_failure"])
        self.assertFalse(result["system_resolver"]["ok"])
        self.assertTrue(result["secondary_resolvers"][0]["ok"])
        self.assertTrue(result["diagnostic_http"]["success"])
        self.assertEqual(result["diagnostic_http"]["sni_host"], "monitor.example")
        mock_http.assert_called_once()
        call_args = mock_http.call_args
        self.assertEqual(call_args[0][0], "https://monitor.example/status")
        self.assertEqual(call_args[0][1], "203.0.113.9")

    @patch("services.dns_diagnostics.diagnostic_https_get")
    @patch("services.dns_diagnostics.resolve_via_secondary")
    @patch("services.dns_diagnostics.resolve_system")
    def test_all_fail_not_monitoring_side(
        self, mock_system, mock_secondary, mock_http
    ):
        mock_system.return_value = ResolverResult(
            resolver="system",
            ok=False,
            error="NXDOMAIN",
            nxdomain=True,
        )
        mock_secondary.side_effect = [
            ResolverResult(
                resolver="udp:1.1.1.1",
                ok=False,
                error="NXDOMAIN",
                nxdomain=True,
            ),
            ResolverResult(
                resolver="udp:8.8.8.8",
                ok=False,
                error="NXDOMAIN",
                nxdomain=True,
            ),
        ]

        result = self.service.diagnose_check_failure(
            "https://gone.example/",
            error_type="dns",
        )

        self.assertFalse(result["system_ok"])
        self.assertEqual(
            result["classification"], CLASSIFICATION_MISSING_PUBLIC_DNS
        )
        self.assertFalse(result["is_monitoring_side_dns_failure"])
        self.assertFalse(result["monitoring_side_failure"])
        mock_http.assert_not_called()

    @patch("services.dns_diagnostics.diagnostic_https_get")
    @patch("services.dns_diagnostics.resolve_via_secondary")
    @patch("services.dns_diagnostics.resolve_system")
    def test_secondary_ok_http_disabled_is_monitoring_side(
        self, mock_system, mock_secondary, mock_http
    ):
        service = DnsDiagnosticService(
            DnsDiagnosticConfig(
                secondary_resolvers=("1.1.1.1",),
                enable_diagnostic_http=False,
                timeout=1.0,
            )
        )
        mock_system.return_value = ResolverResult(
            resolver="system", ok=False, error="fail"
        )
        mock_secondary.return_value = ResolverResult(
            resolver="udp:1.1.1.1", ok=True, addrs=["203.0.113.1"]
        )

        result = service.diagnose_check_failure(
            "https://local-dns-broken.example/",
            error_type="dns",
        )
        self.assertTrue(result["is_monitoring_side_dns_failure"])
        self.assertIsNone(result["http"])
        mock_http.assert_not_called()

    @patch("services.dns_diagnostics.socket.setdefaulttimeout")
    @patch("services.dns_diagnostics.socket.getaddrinfo")
    def test_resolve_system_success(self, mock_getaddrinfo, _mock_timeout):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.1", 0)),
        ]
        result = resolve_system("dup.example", timeout=1.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.addrs, ["203.0.113.1"])


if __name__ == "__main__":
    unittest.main()
