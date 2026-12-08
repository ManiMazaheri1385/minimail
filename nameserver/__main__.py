"""Minimal RFC 1035 UDP DNS server supporting A and MX records from zones.txt."""

from __future__ import annotations

import logging
import os
import signal
import socket
import struct
import sys
from pathlib import Path
from typing import Any

QTYPE_A = 1
QTYPE_MX = 15
QCLASS_IN = 1
QTYPE_MAP = {QTYPE_A: "A", QTYPE_MX: "MX"}

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4

logger = logging.getLogger("nameserver")


def encode_dns_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 label format without compression."""
    cleaned = name.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        encoded = label.encode("ascii")
        if not 1 <= len(encoded) <= 63:
            raise ValueError(f"Invalid DNS label length in {name!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name starting at `offset`, returning (name, next_offset)."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen_offsets: set[int] = set()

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
            if pointer in seen_offsets:
                raise ValueError("DNS compression pointer loop")
            seen_offsets.add(pointer)
            if not jumped:
                next_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        if (length & 0xC0) != 0:
            raise ValueError("Unsupported DNS label type")
        offset += 1
        if offset + length > len(packet):
            raise ValueError("Truncated DNS label")
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length

    return ".".join(labels), next_offset


def load_zone(path: str | os.PathLike[str]) -> tuple[dict[tuple[str, str], list[dict[str, Any]]], set[str]]:
    """Load and validate A and MX records from `zones.txt`."""
    records: dict[tuple[str, str], list[dict[str, Any]]] = {}
    known_names: set[str] = set()

    with Path(path).open(encoding="utf-8") as fh:
        for line_num, raw_line in enumerate(fh, start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 4:
                raise ValueError(f"Line {line_num}: invalid zone record {raw_line!r}")

            name_raw, kind_raw, ttl_raw, *value = parts
            name = name_raw.rstrip(".").lower()
            kind = kind_raw.upper()
            ttl = int(ttl_raw)
            if ttl < 0:
                raise ValueError(f"Line {line_num}: negative TTL {ttl}")

            if kind == "A":
                if len(value) != 1:
                    raise ValueError(f"Line {line_num}: A record must have 1 IP value")
                socket.inet_aton(value[0])
                parsed_value: Any = value[0]
            elif kind == "MX":
                if len(value) != 2:
                    raise ValueError(f"Line {line_num}: MX record must have preference and host")
                pref = int(value[0])
                if not 0 <= pref <= 65535:
                    raise ValueError(f"Line {line_num}: invalid MX preference {pref}")
                exchange = value[1].rstrip(".").lower()
                if not exchange:
                    raise ValueError(f"Line {line_num}: empty MX target")
                parsed_value = (pref, exchange)
            else:
                raise ValueError(f"Line {line_num}: unsupported record type {kind!r}")

            known_names.add(name)
            records.setdefault((name, kind), []).append({"ttl": ttl, "value": parsed_value})

    return records, known_names


def build_dns_response(
    query_packet: bytes,
    records: dict[tuple[str, str], list[dict[str, Any]]],
    known_names: set[str],
) -> bytes:
    """Parse a single-question RFC 1035 UDP DNS query and return the binary response."""
    if len(query_packet) < 12:
        raise ValueError("DNS packet shorter than 12-byte header")

    tx_id, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", query_packet[:12]
    )
    opcode = (flags >> 11) & 0x0F
    rd = flags & 0x0100

    def _error_response(rcode: int, question_bytes: bytes = b"", qd: int = 0) -> bytes:
        resp_flags = 0x8000 | (opcode << 11) | 0x0400 | rd | (rcode & 0x0F)
        header = struct.pack("!HHHHHH", tx_id, resp_flags, qd, 0, 0, 0)
        return header + question_bytes

    if qdcount != 1:
        return _error_response(RCODE_FORMERR)

    try:
        qname_raw, q_end = decode_dns_name(query_packet, 12)
        if q_end + 4 > len(query_packet):
            return _error_response(RCODE_FORMERR)
        qtype, qclass = struct.unpack("!HH", query_packet[q_end : q_end + 4])
    except ValueError:
        return _error_response(RCODE_FORMERR)

    question_bytes = query_packet[12 : q_end + 4]
    qname = qname_raw.rstrip(".").lower()

    if qclass != QCLASS_IN or qtype not in QTYPE_MAP:
        return _error_response(RCODE_NOTIMP, question_bytes, qd=1)

    if qname not in known_names:
        logger.info("DNS query %s %s -> NXDOMAIN", qname, QTYPE_MAP[qtype])
        return _error_response(RCODE_NXDOMAIN, question_bytes, qd=1)

    kind = QTYPE_MAP[qtype]
    matched = records.get((qname, kind), [])
    encoded_qname = encode_dns_name(qname)

    answers = bytearray()
    for entry in matched:
        ttl = entry["ttl"]
        if kind == "A":
            rdata = socket.inet_aton(entry["value"])
        else:
            pref, exchange = entry["value"]
            rdata = struct.pack("!H", pref) + encode_dns_name(exchange)

        answers.extend(encoded_qname)
        answers.extend(struct.pack("!HHIH", qtype, QCLASS_IN, ttl, len(rdata)))
        answers.extend(rdata)

    resp_flags = 0x8000 | (opcode << 11) | 0x0400 | rd | RCODE_NOERROR
    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, len(matched), 0, 0)
    logger.info("DNS query %s %s -> %d answer(s)", qname, kind, len(matched))
    return header + question_bytes + bytes(answers)


class NameServer:
    """UDP DNS server runnable either standalone or embedded in tests."""

    def __init__(
        self,
        zone_file: str | os.PathLike[str],
        host: str = "0.0.0.0",
        port: int = 53,
    ) -> None:
        self.zone_file = Path(zone_file)
        self.records, self.known_names = load_zone(self.zone_file)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.5)
        self.host, self.port = self.sock.getsockname()
        self._running = False

    def serve_forever(self) -> None:
        self._running = True
        logger.info(
            "Listening on %s:%d with %d record key(s) from %s",
            self.host,
            self.port,
            len(self.records),
            self.zone_file,
        )
        while self._running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                if not self._running:
                    break
                raise
            try:
                response = build_dns_response(data, self.records, self.known_names)
                self.sock.sendto(response, addr)
            except Exception as exc:
                logger.warning("Failed to handle packet from %s: %s", addr, exc)

    def stop(self) -> None:
        self._running = False
        self.sock.close()


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    )
    zone_file = os.environ.get("ZONE_FILE", "zones.txt")
    port = int(os.environ.get("DNS_PORT", "53"))
    host = os.environ.get("DNS_HOST", "0.0.0.0")

    server = NameServer(zone_file=zone_file, host=host, port=port)

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        server.stop()

    signal.signal(signal.SIGTERM, _handle_sigterm)
    if hasattr(signal, "SIGINT"):
        signal.signal(signal.SIGINT, _handle_sigterm)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
