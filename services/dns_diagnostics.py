"""DNS failure diagnostics for health-check monitoring.

Distinguishes local resolver problems from genuine site/DNS outages using
the system resolver plus optional secondary public resolvers (stdlib UDP
A/AAAA queries) and an optional HTTPS probe that preserves SNI + cert
validation while connecting to a resolved IP.
"""

from __future__ import annotations

import logging
import random
import socket
import ssl
import struct
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Sequence
from urllib.parse import urlparse

import certifi

logger = logging.getLogger(__name__)

DEFAULT_SECONDARY_RESOLVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")

CLASSIFICATION_OK = "ok"
CLASSIFICATION_LOCAL_RESOLVER_FAILURE = "local_resolver_failure"
CLASSIFICATION_MISSING_PUBLIC_DNS = "missing_public_dns"
CLASSIFICATION_DNS_SERVER_FAILURE = "dns_server_failure"
CLASSIFICATION_NETWORK_FAILURE = "network_failure"

_DNS_TYPE_A = 1
_DNS_TYPE_AAAA = 28
_DNS_CLASS_IN = 1
_RCODE_NOERROR = 0
_RCODE_SERVFAIL = 2
_RCODE_NXDOMAIN = 3


@dataclass
class DnsDiagnosticConfig:
    """Tunables for DNS diagnostics (no production hostnames)."""

    secondary_resolvers: tuple[str, ...] = DEFAULT_SECONDARY_RESOLVERS
    enable_diagnostic_http: bool = True
    timeout: float = 5.0
    dns_port: int = 53


@dataclass
class ResolverResult:
    """Outcome of resolving a hostname against one resolver path."""

    resolver: str
    ok: bool
    addrs: list[str] = field(default_factory=list)
    error: Optional[str] = None
    rcode: Optional[int] = None
    timed_out: bool = False
    nxdomain: bool = False
    servfail: bool = False
    network_error: bool = False
    latency_ms: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _encode_qname(hostname: str) -> bytes:
    parts: list[bytes] = []
    for label in hostname.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna")
        if len(raw) > 63:
            raise ValueError(f"DNS label too long: {label!r}")
        parts.append(bytes([len(raw)]) + raw)
    parts.append(b"\x00")
    return b"".join(parts)


def _build_dns_query(hostname: str, qtype: int, query_id: int) -> bytes:
    header = struct.pack(
        "!HHHHHH",
        query_id & 0xFFFF,
        0x0100,  # RD=1 standard query
        1,
        0,
        0,
        0,
    )
    question = _encode_qname(hostname) + struct.pack("!HH", qtype, _DNS_CLASS_IN)
    return header + question


def _skip_name(payload: bytes, offset: int) -> int:
    """Advance past a DNS name (labels or compression pointer)."""

    length = len(payload)
    while offset < length:
        label_len = payload[offset]
        if label_len == 0:
            return offset + 1
        if label_len & 0xC0 == 0xC0:
            if offset + 1 >= length:
                raise ValueError("Truncated DNS name pointer")
            return offset + 2
        offset += 1 + label_len
    raise ValueError("Truncated DNS name")


def _parse_dns_answers(
    payload: bytes, expected_id: int, qtype: int
) -> tuple[list[str], int]:
    """Parse A/AAAA answers; return (addrs, rcode)."""

    if len(payload) < 12:
        raise ValueError("DNS response too short")
    resp_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", payload[:12]
    )
    if resp_id != (expected_id & 0xFFFF):
        raise ValueError("DNS response id mismatch")
    rcode = flags & 0x0F
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(payload, offset)
        offset += 4  # QTYPE + QCLASS

    addrs: list[str] = []
    for _ in range(ancount):
        offset = _skip_name(payload, offset)
        if offset + 10 > len(payload):
            raise ValueError("Truncated DNS answer")
        atype, _aclass, _ttl, rdlength = struct.unpack(
            "!HHIH", payload[offset : offset + 10]
        )
        offset += 10
        rdata = payload[offset : offset + rdlength]
        offset += rdlength
        if atype == _DNS_TYPE_A and qtype == _DNS_TYPE_A and rdlength == 4:
            addrs.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif atype == _DNS_TYPE_AAAA and qtype == _DNS_TYPE_AAAA and rdlength == 16:
            addrs.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return addrs, rcode


def query_dns_udp(
    hostname: str,
    resolver: str,
    *,
    qtype: int = _DNS_TYPE_A,
    timeout: float = 5.0,
    port: int = 53,
) -> ResolverResult:
    """Minimal UDP DNS A/AAAA query via stdlib sockets (no dnspython)."""

    label = f"udp:{resolver}"
    query_id = random.randint(0, 0xFFFF)
    started = time.perf_counter()
    try:
        packet = _build_dns_query(hostname, qtype, query_id)
    except ValueError as error:
        return ResolverResult(
            resolver=label, ok=False, error=str(error), network_error=True
        )

    sock: Optional[socket.socket] = None
    try:
        family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(packet, (resolver, port))
        payload, _addr = sock.recvfrom(4096)
        addrs, rcode = _parse_dns_answers(payload, query_id, qtype)
        latency_ms = (time.perf_counter() - started) * 1000.0
        if rcode == _RCODE_NXDOMAIN:
            return ResolverResult(
                resolver=label,
                ok=False,
                error="NXDOMAIN",
                rcode=rcode,
                nxdomain=True,
                latency_ms=latency_ms,
            )
        if rcode == _RCODE_SERVFAIL:
            return ResolverResult(
                resolver=label,
                ok=False,
                error="SERVFAIL",
                rcode=rcode,
                servfail=True,
                latency_ms=latency_ms,
            )
        if rcode != _RCODE_NOERROR:
            return ResolverResult(
                resolver=label,
                ok=False,
                error=f"DNS rcode {rcode}",
                rcode=rcode,
                servfail=True,
                latency_ms=latency_ms,
            )
        if not addrs:
            return ResolverResult(
                resolver=label,
                ok=False,
                error="No answers",
                rcode=rcode,
                latency_ms=latency_ms,
            )
        return ResolverResult(
            resolver=label,
            ok=True,
            addrs=addrs,
            rcode=rcode,
            latency_ms=latency_ms,
        )
    except socket.timeout:
        return ResolverResult(
            resolver=label,
            ok=False,
            error="timeout",
            timed_out=True,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
    except OSError as error:
        return ResolverResult(
            resolver=label,
            ok=False,
            error=str(error),
            network_error=True,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
    except ValueError as error:
        return ResolverResult(
            resolver=label,
            ok=False,
            error=str(error),
            network_error=True,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def resolve_system(hostname: str, timeout: float = 5.0) -> ResolverResult:
    """Resolve via the OS/system resolver (getaddrinfo)."""

    previous = socket.getdefaulttimeout()
    started = time.perf_counter()
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        addrs: list[str] = []
        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            addr = sockaddr[0]
            if addr not in seen:
                seen.add(addr)
                addrs.append(addr)
        latency_ms = (time.perf_counter() - started) * 1000.0
        if not addrs:
            return ResolverResult(
                resolver="system",
                ok=False,
                error="No addresses from getaddrinfo",
                latency_ms=latency_ms,
            )
        return ResolverResult(
            resolver="system", ok=True, addrs=addrs, latency_ms=latency_ms
        )
    except socket.gaierror as error:
        message = str(error)
        nxdomain = error.errno in {
            getattr(socket, "EAI_NONAME", -2),
            getattr(socket, "EAI_NODATA", -5),
        } or "name or service not known" in message.lower()
        return ResolverResult(
            resolver="system",
            ok=False,
            error=message,
            nxdomain=nxdomain,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
    except (socket.timeout, TimeoutError) as error:
        return ResolverResult(
            resolver="system",
            ok=False,
            error=str(error) or "timeout",
            timed_out=True,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
    except OSError as error:
        return ResolverResult(
            resolver="system",
            ok=False,
            error=str(error),
            network_error=True,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
    finally:
        socket.setdefaulttimeout(previous)


def resolve_via_secondary(
    hostname: str,
    resolver: str,
    *,
    timeout: float = 5.0,
    port: int = 53,
) -> ResolverResult:
    """Query A then AAAA over UDP against a secondary resolver."""

    a_result = query_dns_udp(
        hostname, resolver, qtype=_DNS_TYPE_A, timeout=timeout, port=port
    )
    aaaa_result = query_dns_udp(
        hostname, resolver, qtype=_DNS_TYPE_AAAA, timeout=timeout, port=port
    )

    addrs = list(dict.fromkeys(a_result.addrs + aaaa_result.addrs))
    latency_ms = max(
        x
        for x in (a_result.latency_ms, aaaa_result.latency_ms)
        if x is not None
    ) if (a_result.latency_ms is not None or aaaa_result.latency_ms is not None) else None

    if addrs:
        return ResolverResult(
            resolver=f"udp:{resolver}",
            ok=True,
            addrs=addrs,
            rcode=_RCODE_NOERROR,
            latency_ms=latency_ms,
        )

    for candidate in (a_result, aaaa_result):
        if candidate.nxdomain:
            return ResolverResult(
                resolver=f"udp:{resolver}",
                ok=False,
                error="NXDOMAIN",
                rcode=_RCODE_NXDOMAIN,
                nxdomain=True,
                latency_ms=latency_ms,
            )
    for candidate in (a_result, aaaa_result):
        if candidate.servfail:
            return ResolverResult(
                resolver=f"udp:{resolver}",
                ok=False,
                error=candidate.error or "SERVFAIL",
                rcode=candidate.rcode,
                servfail=True,
                latency_ms=latency_ms,
            )
    for candidate in (a_result, aaaa_result):
        if candidate.timed_out:
            return ResolverResult(
                resolver=f"udp:{resolver}",
                ok=False,
                error="timeout",
                timed_out=True,
                latency_ms=latency_ms,
            )
    for candidate in (a_result, aaaa_result):
        if candidate.network_error:
            return ResolverResult(
                resolver=f"udp:{resolver}",
                ok=False,
                error=candidate.error,
                network_error=True,
                latency_ms=latency_ms,
            )
    return ResolverResult(
        resolver=f"udp:{resolver}",
        ok=False,
        error=a_result.error or aaaa_result.error or "No answers",
        rcode=a_result.rcode or aaaa_result.rcode,
        latency_ms=latency_ms,
    )


def classify_dns_results(
    system: ResolverResult, secondaries: Sequence[ResolverResult]
) -> str:
    """Classify based on system vs secondary outcomes."""

    secondary_ok = any(item.ok for item in secondaries)
    if system.ok:
        return CLASSIFICATION_OK
    if secondary_ok:
        return CLASSIFICATION_LOCAL_RESOLVER_FAILURE

    all_results = [system, *secondaries]
    if all_results and all(item.nxdomain for item in all_results):
        return CLASSIFICATION_MISSING_PUBLIC_DNS

    # Soft NXDOMAIN detection from error text (system gaierror paths).
    errors = " ".join((item.error or "").lower() for item in all_results)
    if ("nxdomain" in errors or "name or service not known" in errors) and not any(
        item.ok for item in all_results
    ):
        if all(
            item.nxdomain
            or "nxdomain" in (item.error or "").lower()
            or "name or service not known" in (item.error or "").lower()
            for item in all_results
        ):
            return CLASSIFICATION_MISSING_PUBLIC_DNS

    if any(item.timed_out or item.servfail for item in all_results):
        return CLASSIFICATION_DNS_SERVER_FAILURE
    if "timed out" in errors or "timeout" in errors or "servfail" in errors:
        return CLASSIFICATION_DNS_SERVER_FAILURE

    if any(item.network_error for item in all_results):
        return CLASSIFICATION_NETWORK_FAILURE
    if "network" in errors or "unreachable" in errors:
        return CLASSIFICATION_NETWORK_FAILURE

    if all(not item.ok for item in all_results):
        return CLASSIFICATION_DNS_SERVER_FAILURE
    return CLASSIFICATION_OK


def diagnostic_https_get(
    url: str,
    ip: str,
    *,
    timeout: float = 5.0,
    user_agent: str = "dynamic-dns-dns-diagnostics/1.0",
) -> dict[str, Any]:
    """HTTPS GET to ``ip`` with Host/SNI = hostname and full cert validation.

    Never disables certificate verification.
    """

    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        return {
            "ok": False,
            "status_code": None,
            "error": "URL missing hostname",
            "ip": ip,
            "hostname": None,
        }
    scheme = (parsed.scheme or "https").lower()
    if scheme != "https":
        return {
            "ok": False,
            "status_code": None,
            "error": f"Unsupported scheme for diagnostic HTTPS: {scheme}",
            "ip": ip,
            "hostname": hostname,
        }

    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    context = ssl.create_default_context(cafile=certifi.where())
    # Explicitly keep verification enabled (never CERT_NONE / check_hostname=False).
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True

    started = time.perf_counter()
    sock: Optional[socket.socket] = None
    ssock: Optional[ssl.SSLSocket] = None
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        ssock = context.wrap_socket(sock, server_hostname=hostname)
        sock = None  # ownership transferred to ssock
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {hostname}\r\n"
            f"User-Agent: {user_agent}\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii", errors="strict")
        ssock.settimeout(timeout)
        ssock.sendall(request)
        chunks: list[bytes] = []
        while True:
            try:
                data = ssock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 65536:
                break
        raw = b"".join(chunks)
        status_code: Optional[int] = None
        if raw.startswith(b"HTTP/"):
            try:
                status_line = raw.split(b"\r\n", 1)[0].decode("ascii", "replace")
                parts = status_line.split()
                if len(parts) >= 2:
                    status_code = int(parts[1])
            except (ValueError, IndexError):
                status_code = None
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        ok = status_code is not None and 100 <= status_code < 600
        return {
            "ok": ok,
            "status_code": status_code,
            "error": None if ok else "Invalid or empty HTTP response",
            "ip": ip,
            "hostname": hostname,
            "response_time_ms": round(elapsed_ms, 2),
            "server_hostname": hostname,
            "verify_mode": int(context.verify_mode),
            "check_hostname": bool(context.check_hostname),
        }
    except ssl.SSLError as error:
        return {
            "ok": False,
            "status_code": None,
            "error": f"ssl: {error}",
            "ip": ip,
            "hostname": hostname,
            "response_time_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "server_hostname": hostname,
            "verify_mode": int(context.verify_mode),
            "check_hostname": bool(context.check_hostname),
        }
    except OSError as error:
        return {
            "ok": False,
            "status_code": None,
            "error": str(error),
            "ip": ip,
            "hostname": hostname,
            "response_time_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "server_hostname": hostname,
            "verify_mode": int(context.verify_mode),
            "check_hostname": bool(context.check_hostname),
        }
    finally:
        if ssock is not None:
            try:
                ssock.close()
            except OSError:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class DnsDiagnosticService:
    """Diagnose whether a check failure is local DNS vs site/public DNS."""

    def __init__(self, config: Optional[DnsDiagnosticConfig] = None) -> None:
        self.config = config or DnsDiagnosticConfig()

    @staticmethod
    def _secondary_api_dict(item: ResolverResult) -> dict[str, Any]:
        """API/contract shape for one secondary resolver result."""

        server = item.resolver
        if server.startswith("udp:"):
            server = server[4:]
        return {
            "server": server,
            "ok": item.ok,
            "addresses": list(item.addrs),
            "error": item.error,
            "latency_ms": item.latency_ms,
            # Internal detail flags retained for classify/debug consumers.
            "resolver": item.resolver,
            "addrs": list(item.addrs),
            "rcode": item.rcode,
            "timed_out": item.timed_out,
            "nxdomain": item.nxdomain,
            "servfail": item.servfail,
            "network_error": item.network_error,
        }

    @staticmethod
    def _http_api_dict(
        http_result: Optional[dict[str, Any]], *, attempted: bool
    ) -> Optional[dict[str, Any]]:
        if http_result is None:
            return None
        success = bool(http_result.get("ok"))
        return {
            "attempted": attempted,
            "success": success,
            "status_code": http_result.get("status_code"),
            "response_time_ms": http_result.get("response_time_ms"),
            "error": http_result.get("error"),
            "resolved_ip": http_result.get("ip"),
            "sni_host": http_result.get("hostname")
            or http_result.get("server_hostname"),
            "cert_validated": bool(
                http_result.get("check_hostname")
                and http_result.get("verify_mode") == int(ssl.CERT_REQUIRED)
                and success
            )
            if attempted and http_result.get("verify_mode") is not None
            else (success if attempted else False),
            # Flat aliases used by unit tests / callers.
            "ok": success,
            "ip": http_result.get("ip"),
            "hostname": http_result.get("hostname"),
            "server_hostname": http_result.get("server_hostname"),
            "verify_mode": http_result.get("verify_mode"),
            "check_hostname": http_result.get("check_hostname"),
        }

    def diagnose_hostname(self, hostname: str) -> dict[str, Any]:
        """Resolve ``hostname`` via system + secondaries and classify."""

        timeout = self.config.timeout
        system = resolve_system(hostname, timeout=timeout)
        secondary_results = [
            resolve_via_secondary(
                hostname,
                resolver,
                timeout=timeout,
                port=self.config.dns_port,
            )
            for resolver in self.config.secondary_resolvers
        ]
        classification = classify_dns_results(system, secondary_results)
        secondaries = [self._secondary_api_dict(item) for item in secondary_results]
        checked_at = datetime.now(timezone.utc).isoformat()
        return {
            "hostname": hostname,
            "checked_at": checked_at,
            # Assignment / flat fields
            "system_ok": system.ok,
            "system_addrs": list(system.addrs),
            "system_error": system.error,
            "secondaries": secondaries,
            # API contract fields (health_monitor / Infrastructure API)
            "system_resolver": {
                "ok": system.ok,
                "addresses": list(system.addrs),
                "error": system.error,
                "latency_ms": system.latency_ms,
            },
            "secondary_resolvers": secondaries,
            "classification": classification,
        }

    def diagnose_check_failure(
        self,
        url: str,
        error_type: Optional[str] = None,
        *,
        hostname: Optional[str] = None,
        enable_http: Optional[bool] = None,
    ) -> dict[str, Any]:
        """Full diagnostic payload suitable for JSON storage.

        ``is_monitoring_side_dns_failure`` / ``monitoring_side_failure`` are True
        when the system resolver fails but secondary DNS succeeds and (when HTTP
        diagnostics are enabled) an HTTPS probe to a secondary-resolved IP also
        succeeds — i.e. the site is reachable and local monitoring DNS is the
        problem. When HTTP diagnostics are disabled, secondary success alone
        is enough.
        """

        parsed = urlparse(url)
        host = hostname or parsed.hostname
        checked_at = datetime.now(timezone.utc).isoformat()
        if not host:
            empty = {
                "url": url,
                "hostname": None,
                "checked_at": checked_at,
                "error_type": error_type,
                "trigger_error_type": error_type,
                "system_ok": False,
                "system_addrs": [],
                "system_error": "URL missing hostname",
                "secondaries": [],
                "system_resolver": {
                    "ok": False,
                    "addresses": [],
                    "error": "URL missing hostname",
                    "latency_ms": None,
                },
                "secondary_resolvers": [],
                "classification": CLASSIFICATION_NETWORK_FAILURE,
                "http": None,
                "diagnostic_http": None,
                "is_monitoring_side_dns_failure": False,
                "monitoring_side_failure": False,
            }
            return empty

        dns = self.diagnose_hostname(host)
        secondary_ok = any(item.get("ok") for item in dns["secondaries"])
        secondary_addrs: list[str] = []
        for item in dns["secondaries"]:
            if item.get("ok"):
                for addr in item.get("addrs") or item.get("addresses") or []:
                    if addr not in secondary_addrs:
                        secondary_addrs.append(addr)

        do_http = (
            self.config.enable_diagnostic_http
            if enable_http is None
            else enable_http
        )
        raw_http: Optional[dict[str, Any]] = None
        http_ok = False
        http_attempted = False
        if do_http and secondary_addrs:
            probe_ip = next(
                (a for a in secondary_addrs if ":" not in a), secondary_addrs[0]
            )
            raw_http = diagnostic_https_get(
                url, probe_ip, timeout=self.config.timeout
            )
            http_attempted = True
            http_ok = bool(raw_http.get("ok"))
        elif do_http and not secondary_addrs:
            raw_http = {
                "ok": False,
                "status_code": None,
                "error": "No secondary-resolved IP for HTTPS probe",
                "ip": None,
                "hostname": host,
            }
            http_attempted = True

        if not dns["system_ok"] and secondary_ok:
            if do_http:
                is_monitoring_side = http_ok
            else:
                is_monitoring_side = True
        else:
            is_monitoring_side = False

        classification = dns["classification"]
        if is_monitoring_side:
            classification = CLASSIFICATION_LOCAL_RESOLVER_FAILURE

        http_api = self._http_api_dict(raw_http, attempted=http_attempted)

        return {
            "url": url,
            "hostname": host,
            "checked_at": dns["checked_at"],
            "error_type": error_type,
            "trigger_error_type": error_type,
            "system_ok": dns["system_ok"],
            "system_addrs": dns["system_addrs"],
            "system_error": dns["system_error"],
            "secondaries": dns["secondaries"],
            "system_resolver": dns["system_resolver"],
            "secondary_resolvers": dns["secondary_resolvers"],
            "classification": classification,
            "http": http_api,
            "diagnostic_http": http_api,
            "is_monitoring_side_dns_failure": is_monitoring_side,
            "monitoring_side_failure": is_monitoring_side,
        }
