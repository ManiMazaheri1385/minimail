"""Server-to-server email delivery (HELLO + RELAY + optional attachments)."""

from __future__ import annotations

import logging
import socket
from pathlib import Path
from typing import Any

from mailserver.dns_client import DNSClient, DNSPermanentError, DNSTemporaryError
from mailserver.protocol import (
    DEFAULT_PORT,
    TRANSFER_TIMEOUT,
    ProtocolError,
    recv_message,
    send_file,
    send_message,
)

logger = logging.getLogger("mailserver.relay")


def relay_email(
    dns_client: DNSClient,
    source_domain: str,
    target_domain: str,
    msg_id: str,
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    attachments: list[dict[str, Any]],
    attachment_paths: list[Path],
    target_port: int = DEFAULT_PORT,
    timeout: float = TRANSFER_TIMEOUT,
) -> tuple[int, str]:
    """Resolve `target_domain` via DNS and deliver email once over TCP (no queue/retry).

    Returns (send_code, message) where `send_code` is 200 on RELAY 250, or the
    appropriate 4xx/5xx code (e.g. 409, 451, 550) on failure.
    """
    try:
        target_ip = dns_client.resolve_mx(target_domain)
    except DNSPermanentError as exc:
        logger.info("Relay permanent DNS failure for msg_id=%s (%s): %s", msg_id, target_domain, exc)
        return 550, str(exc)
    except DNSTemporaryError as exc:
        logger.warning("Relay temporary DNS failure for msg_id=%s (%s): %s", msg_id, target_domain, exc)
        return 451, str(exc)

    try:
        sock = socket.create_connection((target_ip, target_port), timeout=timeout)
    except (TimeoutError, OSError) as exc:
        logger.warning(
            "Relay connection failed msg_id=%s target=%s:%d: %s",
            msg_id,
            target_ip,
            target_port,
            exc,
        )
        return 451, f"Failed to connect to destination server {target_ip}:{target_port}: {exc}"

    try:
        with sock:
            sock.settimeout(timeout)
            send_message(sock, {"type": "HELLO", "domain": source_domain})
            hello_resp = recv_message(sock)
            if hello_resp.get("type") != "HELLO" or hello_resp.get("code") != 200:
                code = hello_resp.get("code", 451)
                msg = hello_resp.get("message", "HELLO rejected by destination server")
                return (code if isinstance(code, int) else 451), str(msg)

            relay_req = {
                "type": "RELAY",
                "msg_id": msg_id,
                "from": sender,
                "to": recipient,
                "subject": subject,
                "body": body,
                "attachments": attachments,
            }
            send_message(sock, relay_req)
            resp = recv_message(sock)

            if attachments:
                if resp.get("code") != 202:
                    code = resp.get("code", 451)
                    msg = resp.get("message", "Destination rejected RELAY")
                    _best_effort_quit(sock)
                    return (code if isinstance(code, int) else 451), str(msg)

                for path in attachment_paths:
                    send_file(sock, path)
                resp = recv_message(sock)

            code = resp.get("code")
            msg = str(resp.get("message", ""))
            _best_effort_quit(sock)

            if code == 250:
                logger.info("Relay delivered msg_id=%s to %s (%s)", msg_id, recipient, target_ip)
                return 200, "Delivered"
            if isinstance(code, int):
                logger.info("Relay returned code=%d msg_id=%s: %s", code, msg_id, msg)
                return code, msg or f"Destination server returned {code}"
            return 451, "Invalid response from destination server"
    except (TimeoutError, ConnectionError, ProtocolError, OSError) as exc:
        logger.warning("Relay transfer error msg_id=%s target=%s: %s", msg_id, target_ip, exc)
        return 451, f"Relay communication error: {exc}"


def _best_effort_quit(sock: socket.socket) -> None:
    try:
        send_message(sock, {"type": "QUIT"})
        recv_message(sock)
    except Exception:
        pass
