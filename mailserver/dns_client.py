"""RFC 1035 UDP DNS client with TTL caching, 1s timeout, and up to 3 retries."""

from __future__ import annotations

import logging
import random
import socket
import struct
import threading
import time
from typing import Any

QTYPE_A = 1
QTYPE_MX = 15
QCLASS_IN = 1

RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3

logger = logging.getLogger("mailserver.dns")


class DNSError(Exception):
    """Base DNS lookup error."""


class DNSPermanentError(DNSError):
    """Domain or required MX/A record does not exist (maps to 550)."""


class DNSTemporaryError(DNSError):
    """Name server did not respond in time (maps to 451)."""


def _encode_dns_name(name: str) -> bytes:
    cleaned = name.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen: set[int] = set()

    while True:
        if offset >= len(packet):
            raise ValueError("Truncated DNS name")
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer in seen:
                raise ValueError("DNS pointer loop")
            seen.add(pointer)
            if not jumped:
                next_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        if (length & 0xC0) != 0:
            raise ValueError("Invalid DNS label")
        offset += 1
        if offset + length > len(packet):
            raise ValueError("Truncated DNS label")
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length

    return ".".join(labels), next_offset


def _build_query(tx_id: int, qname: str, qtype: int) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", qtype, QCLASS_IN)
    return header + question


def _parse_response(packet: bytes, expected_tx_id: int, expected_qtype: int) -> tuple[int, list[tuple[int, Any]]]:
    if len(packet) < 12:
        raise ValueError("Short DNS response")
    tx_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if tx_id != expected_tx_id:
        raise ValueError("Transaction ID mismatch")
    if (flags & 0x8000) == 0:
        raise ValueError("Not a DNS response")

    rcode = flags & 0x0F
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("Truncated DNS question")
        offset += 4

    answers: list[tuple[int, Any]] = []
    for _ in range(ancount):
        _, offset = _decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("Truncated DNS answer header")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise ValueError("Truncated DNS RDATA")
        rdata = packet[offset : offset + rdlength]
        rdata_offset = offset
        offset += rdlength

        if rclass != QCLASS_IN or rtype != expected_qtype:
            continue
        if rtype == QTYPE_A:
            if rdlength != 4:
                continue
            answers.append((ttl, socket.inet_ntoa(rdata)))
        elif rtype == QTYPE_MX:
            if rdlength < 3:
                continue
            pref = struct.unpack("!H", rdata[:2])[0]
            exchange, _ = _decode_dns_name(packet, rdata_offset + 2)
            answers.append((ttl, (pref, exchange.rstrip(".").lower())))

    return rcode, answers


class DNSClient:
    """UDP DNS resolver with TTL caching and configurable timeout/retries."""

    def __init__(
        self,
        nameserver_ip: str,
        port: int = 53,
        timeout: float = 1.0,
        max_retries: int = 3,
    ) -> None:
        self.nameserver_ip = nameserver_ip
        self.port = port
        self.timeout = timeout
        self.max_retries = max_retries
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, int], tuple[float, list[Any]]] = {}

    def _get_cached(self, key: tuple[str, int]) -> list[Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expires_at, values = entry
            if now >= expires_at:
                del self._cache[key]
                return None
            return list(values)

    def _put_cached(self, key: tuple[str, int], ttl: int, values: list[Any]) -> None:
        if ttl <= 0 or not values:
            return
        expires_at = time.monotonic() + ttl
        with self._lock:
            self._cache[key] = (expires_at, list(values))

    def query(self, qname: str, qtype: int) -> list[Any]:
        """Resolve `qname` for `qtype` (QTYPE_A or QTYPE_MX), consulting TTL cache first."""
        normalized = qname.strip().rstrip(".").lower()
        cache_key = (normalized, qtype)
        cached = self._get_cached(cache_key)
        if cached is not None:
            logger.debug("DNS cache hit for %s type=%d", normalized, qtype)
            return cached

        last_exc: Exception | None = None
        total_attempts = 1 + self.max_retries

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            for attempt in range(1, total_attempts + 1):
                tx_id = random.randint(0, 0xFFFF)
                packet = _build_query(tx_id, normalized, qtype)
                try:
                    sock.sendto(packet, (self.nameserver_ip, self.port))
                    deadline = time.monotonic() + self.timeout
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("DNS query timed out")
                        sock.settimeout(remaining)
                        resp, _ = sock.recvfrom(4096)
                        try:
                            rcode, answers = _parse_response(resp, tx_id, qtype)
                        except ValueError:
                            continue

                        if rcode == RCODE_NXDOMAIN:
                            raise DNSPermanentError(f"Domain not found (NXDOMAIN): {normalized}")
                        if rcode != RCODE_NOERROR:
                            raise DNSPermanentError(f"DNS error rcode={rcode} for {normalized}")
                        if not answers:
                            raise DNSPermanentError(f"No DNS records found for {normalized}")

                        min_ttl = min(ttl for ttl, _ in answers)
                        values = [val for _, val in answers]
                        self._put_cached(cache_key, min_ttl, values)
                        logger.info(
                            "DNS lookup %s type=%d -> %s (ttl=%ds)",
                            normalized,
                            qtype,
                            values,
                            min_ttl,
                        )
                        return values
                except DNSPermanentError:
                    raise
                except (TimeoutError, OSError) as exc:
                    last_exc = exc
                    logger.warning(
                        "DNS attempt %d/%d failed for %s: %s",
                        attempt,
                        total_attempts,
                        normalized,
                        exc,
                    )

        raise DNSTemporaryError(
            f"Name server {self.nameserver_ip}:{self.port} did not respond for {normalized}: {last_exc}"
        )

    def resolve_mx(self, domain: str) -> str:
        """Resolve `domain` via MX -> A records and return target IPv4 address."""
        mx_records = self.query(domain, QTYPE_MX)
        mx_records.sort(key=lambda item: item[0])
        _, mail_host = mx_records[0]
        a_records = self.query(mail_host, QTYPE_A)
        return a_records[0]
