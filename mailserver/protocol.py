"""TCP length-prefixed JSON framing and binary attachment helpers for MiniMail."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
from pathlib import Path
from typing import Any

DEFAULT_PORT = 2525
HEADER_FORMAT = "!I"
HEADER_SIZE = 4
MAX_PAYLOAD = 1_048_576  # 1 MiB
FILE_CHUNK_SIZE = 64 * 1024  # 64 KiB
TRANSFER_TIMEOUT = 10.0  # seconds


class ProtocolError(Exception):
    """Base exception for wire-protocol framing and payload errors."""


class InvalidFrameLengthError(ProtocolError):
    """Raised when the 4-byte frame length is outside [1, MAX_PAYLOAD]."""


class InvalidPayloadError(ProtocolError):
    """Raised when a framed payload is not a valid UTF-8 JSON object."""


def _reject_nan_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {value}")


def recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly `count` bytes from `sock`, handling partial TCP chunks."""
    if count < 0:
        raise ValueError("Byte count must be non-negative")
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Connection closed while reading frame")
        data.extend(chunk)
    return bytes(data)


def encode_message(message: dict[str, Any]) -> bytes:
    """Serialize a dict as a 4-byte big-endian length-prefixed UTF-8 JSON frame."""
    if not isinstance(message, dict):
        raise InvalidPayloadError("Message must be a JSON object")
    payload = json.dumps(
        message,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    length = len(payload)
    if not 0 < length <= MAX_PAYLOAD:
        raise InvalidFrameLengthError(
            f"Frame length {length} outside allowed range 1..{MAX_PAYLOAD}"
        )
    return struct.pack(HEADER_FORMAT, length) + payload


def send_message(sock: socket.socket, message: dict[str, Any]) -> None:
    """Send a single framed JSON message over `sock`."""
    sock.sendall(encode_message(message))


def recv_message(sock: socket.socket) -> dict[str, Any]:
    """Receive and decode one framed JSON object from `sock`."""
    header = recv_exact(sock, HEADER_SIZE)
    length = struct.unpack(HEADER_FORMAT, header)[0]
    if not 0 < length <= MAX_PAYLOAD:
        raise InvalidFrameLengthError(
            f"Frame length {length} outside allowed range 1..{MAX_PAYLOAD}"
        )

    payload = recv_exact(sock, length)
    try:
        text = payload.decode("utf-8")
        message = json.loads(text, parse_constant=_reject_nan_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InvalidPayloadError(f"Invalid JSON payload: {exc}") from exc

    if not isinstance(message, dict):
        raise InvalidPayloadError("Expected a JSON object")
    return message


def make_response(
    msg_type: str,
    code: int,
    message: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build a standard MiniMail JSON response dictionary."""
    resp: dict[str, Any] = {"type": msg_type, "code": code}
    if message is not None:
        resp["message"] = message
    resp.update(extra)
    return resp


def compute_file_metadata(file_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Return attachment metadata dict (`name`, `size`, `sha256`) for a local file."""
    path = Path(file_path)
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(FILE_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return {
        "name": path.name,
        "size": size,
        "sha256": digest.hexdigest(),
    }


def send_file(sock: socket.socket, file_path: str | os.PathLike[str]) -> None:
    """Stream raw file bytes in 64 KiB chunks over `sock` without framing."""
    with Path(file_path).open("rb") as fh:
        while True:
            chunk = fh.read(FILE_CHUNK_SIZE)
            if not chunk:
                break
            sock.sendall(chunk)


def recv_file(sock: socket.socket, size: int, temp_path: str | os.PathLike[str]) -> str:
    """Receive exactly `size` raw bytes into `temp_path` and return lowercase SHA-256 hex."""
    if size < 0:
        raise ValueError("Attachment size cannot be negative")
    digest = hashlib.sha256()
    remaining = size
    with Path(temp_path).open("wb") as fh:
        while remaining > 0:
            chunk = sock.recv(min(FILE_CHUNK_SIZE, remaining))
            if not chunk:
                raise ConnectionError("Connection closed during file transfer")
            fh.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def is_valid_sha256(value: Any) -> bool:
    """Return True if `value` is a 64-character lowercase hexadecimal SHA-256 string."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )
