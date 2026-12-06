"""Multi-threaded MiniMail TCP server implementing client and relay protocols."""

from __future__ import annotations

import logging
import os
import socket
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mailserver.dns_client import DNSClient, DNSPermanentError, DNSTemporaryError
from mailserver.protocol import (
    DEFAULT_PORT,
    TRANSFER_TIMEOUT,
    InvalidFrameLengthError,
    InvalidPayloadError,
    ProtocolError,
    is_valid_sha256,
    make_response,
    recv_file,
    recv_message,
    send_file,
    send_message,
)
from mailserver.relay import relay_email
from mailserver.storage import DuplicateUserError, MailStorage, MessageIdConflictError

logger = logging.getLogger("mailserver.server")

ALL_COMMANDS = {"REGISTER", "LOGIN", "HELLO", "SEND", "LIST", "FETCH", "DELETE", "RELAY", "QUIT"}


@dataclass
class SessionState:
    mode: str = "UNAUTH"  # UNAUTH | USER | SERVER
    username: str | None = None
    peer_domain: str | None = None


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value) > 0


def _parse_email_address(address: Any) -> tuple[str, str] | None:
    if not isinstance(address, str) or any(ch.isspace() for ch in address):
        return None
    parts = address.split("@")
    if len(parts) != 2:
        return None
    local, domain = parts
    domain_clean = domain.rstrip(".").lower()
    if not local or not domain_clean:
        return None
    return local, domain_clean


def _validate_attachments(attachments: Any) -> tuple[bool, str]:
    if not isinstance(attachments, list):
        return False, "'attachments' must be a list"
    for item in attachments:
        if not isinstance(item, dict):
            return False, "Each attachment must be an object"
        name = item.get("name")
        size = item.get("size")
        sha256 = item.get("sha256")
        if (
            not isinstance(name, str)
            or not name
            or "/" in name
            or "\\" in name
            or name in (".", "..")
            or Path(name).name != name
        ):
            return False, f"Invalid attachment name: {name!r}"
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            return False, f"Invalid attachment size for {name!r}"
        if not is_valid_sha256(sha256):
            return False, f"Invalid attachment sha256 for {name!r}"
    return True, ""


def _cleanup_files(paths: list[Path]) -> None:
    for path in paths:
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass


class MailServer:
    """Concurrent TCP mail server for a single domain."""

    def __init__(
        self,
        domain: str,
        storage: MailStorage,
        dns_client: DNSClient | None = None,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        relay_port: int = DEFAULT_PORT,
    ) -> None:
        self.domain = domain.strip().rstrip(".").lower()
        self.storage = storage
        self.dns_client = dns_client
        self.relay_port = relay_port

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)
        self.host, self.port = self._sock.getsockname()

        self._running = False
        self._threads: list[threading.Thread] = []
        self._threads_lock = threading.Lock()

    def serve_forever(self) -> None:
        self._running = True
        logger.info("MailServer for %s listening on %s:%d", self.domain, self.host, self.port)
        while self._running:
            try:
                client_sock, addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                if not self._running:
                    break
                raise
            t = threading.Thread(
                target=self._handle_client,
                args=(client_sock, addr),
                daemon=True,
            )
            with self._threads_lock:
                self._threads = [th for th in self._threads if th.is_alive()]
                self._threads.append(t)
            t.start()

    def stop(self) -> None:
        self._running = False
        try:
            self._sock.close()
        except OSError:
            pass

    def _handle_client(self, sock: socket.socket, addr: tuple[str, int]) -> None:
        session = SessionState()
        logger.info("Client connected from %s:%d", addr[0], addr[1])
        try:
            with sock:
                while self._running:
                    try:
                        req = recv_message(sock)
                    except InvalidFrameLengthError as exc:
                        logger.warning("Invalid frame length from %s: %s", addr, exc)
                        self._safe_send(sock, make_response("ERROR", 400, str(exc)))
                        break
                    except InvalidPayloadError as exc:
                        logger.warning("Invalid JSON payload from %s: %s", addr, exc)
                        self._safe_send(sock, make_response("ERROR", 400, str(exc)))
                        continue
                    except (ConnectionError, TimeoutError, OSError) as exc:
                        logger.info("Client %s disconnected: %s", addr, exc)
                        break

                    try:
                        should_close = self._dispatch(sock, req, session, addr)
                    except (ConnectionError, TimeoutError, OSError) as exc:
                        logger.info("Client %s disconnected during response: %s", addr, exc)
                        break
                    if should_close:
                        break
        finally:
            logger.info("Connection closed for %s:%d (mode=%s, user=%s)", addr[0], addr[1], session.mode, session.username)

    @staticmethod
    def _safe_send(sock: socket.socket, message: dict[str, Any]) -> bool:
        try:
            send_message(sock, message)
            return True
        except OSError:
            return False

    def _dispatch(
        self,
        sock: socket.socket,
        req: dict[str, Any],
        session: SessionState,
        addr: tuple[str, int],
    ) -> bool:
        """Process one request. Returns True if the server should close the connection."""
        cmd = req.get("type")
        if not isinstance(cmd, str) or cmd not in ALL_COMMANDS:
            send_message(sock, make_response("ERROR", 400, "Unknown or invalid command type"))
            return False

        if cmd == "QUIT":
            send_message(sock, make_response("QUIT", 200))
            return True

        if cmd == "REGISTER":
            return self._handle_register(sock, req, session)
        if cmd == "LOGIN":
            return self._handle_login(sock, req, session)
        if cmd == "HELLO":
            return self._handle_hello(sock, req, session)
        if cmd == "SEND":
            return self._handle_send(sock, req, session)
        if cmd == "LIST":
            return self._handle_list(sock, session)
        if cmd == "FETCH":
            return self._handle_fetch(sock, req, session)
        if cmd == "DELETE":
            return self._handle_delete(sock, req, session)
        if cmd == "RELAY":
            return self._handle_relay(sock, req, session)
        return False

    def _handle_register(self, sock: socket.socket, req: dict[str, Any], session: SessionState) -> bool:
        if session.mode != "UNAUTH":
            send_message(sock, make_response("REGISTER", 403, "REGISTER is only allowed before login"))
            return False

        user = req.get("user")
        password = req.get("password")
        if (
            not isinstance(user, str)
            or not user
            or "@" in user
            or any(ch.isspace() for ch in user)
            or not _is_non_empty_str(password)
        ):
            send_message(sock, make_response("REGISTER", 400, "Invalid user or password"))
            return False

        try:
            self.storage.register_user(user, password)
        except DuplicateUserError:
            send_message(sock, make_response("REGISTER", 409, "Username already exists"))
            return False

        logger.info("Registered user %s@%s", user, self.domain)
        send_message(sock, make_response("REGISTER", 200))
        return False

    def _handle_login(self, sock: socket.socket, req: dict[str, Any], session: SessionState) -> bool:
        if session.mode != "UNAUTH":
            send_message(sock, make_response("LOGIN", 403, "Already authenticated on this connection"))
            return False

        user = req.get("user")
        password = req.get("password")
        if not _is_non_empty_str(user) or not _is_non_empty_str(password):
            send_message(sock, make_response("LOGIN", 400, "Missing or invalid credentials format"))
            return False

        if not self.storage.verify_user(user, password):
            logger.warning("Failed login attempt for user=%s", user)
            send_message(sock, make_response("LOGIN", 401, "Invalid credentials"))
            return False

        session.mode = "USER"
        session.username = user
        logger.info("User logged in: %s@%s", user, self.domain)
        send_message(sock, make_response("LOGIN", 200))
        return False

    def _handle_hello(self, sock: socket.socket, req: dict[str, Any], session: SessionState) -> bool:
        if session.mode != "UNAUTH":
            send_message(sock, make_response("HELLO", 403, "HELLO is only allowed on a fresh connection"))
            return False

        domain = req.get("domain")
        if not isinstance(domain, str) or not domain.strip() or any(ch.isspace() for ch in domain):
            send_message(sock, make_response("HELLO", 400, "Invalid domain"))
            return False

        session.mode = "SERVER"
        session.peer_domain = domain.strip().rstrip(".").lower()
        logger.info("Server HELLO from %s", session.peer_domain)
        send_message(sock, make_response("HELLO", 200))
        return False

    def _handle_list(self, sock: socket.socket, session: SessionState) -> bool:
        if session.mode != "USER" or session.username is None:
            send_message(sock, make_response("LIST", 403, "Authentication required"))
            return False

        messages = self.storage.list_emails(session.username)
        send_message(sock, make_response("LIST", 200, messages=messages))
        return False

    def _handle_fetch(self, sock: socket.socket, req: dict[str, Any], session: SessionState) -> bool:
        if session.mode != "USER" or session.username is None:
            send_message(sock, make_response("FETCH", 403, "Authentication required"))
            return False

        msg_id = req.get("msg_id")
        if not isinstance(msg_id, str) or not msg_id.strip():
            send_message(sock, make_response("FETCH", 400, "Invalid msg_id"))
            return False

        fetched = self.storage.fetch_email(session.username, msg_id)
        if fetched is None:
            send_message(sock, make_response("FETCH", 404, "Email not found"))
            return False

        mail, attachment_paths = fetched
        for path in attachment_paths:
            if not path.is_file():
                logger.error("Missing attachment file on disk for msg_id=%s: %s", msg_id, path)
                send_message(sock, make_response("FETCH", 451, "Attachment missing from storage"))
                return False

        send_message(sock, make_response("FETCH", 200, mail=mail))
        for path in attachment_paths:
            send_file(sock, path)
        logger.info("Fetched msg_id=%s for %s", msg_id, session.username)
        return False

    def _handle_delete(self, sock: socket.socket, req: dict[str, Any], session: SessionState) -> bool:
        if session.mode != "USER" or session.username is None:
            send_message(sock, make_response("DELETE", 403, "Authentication required"))
            return False

        msg_id = req.get("msg_id")
        if not isinstance(msg_id, str) or not msg_id.strip():
            send_message(sock, make_response("DELETE", 400, "Invalid msg_id"))
            return False

        deleted = self.storage.delete_email(session.username, msg_id)
        if not deleted:
            send_message(sock, make_response("DELETE", 404, "Email not found"))
            return False

        logger.info("Deleted msg_id=%s for %s", msg_id, session.username)
        send_message(sock, make_response("DELETE", 200))
        return False

    def _receive_attachments(
        self,
        sock: socket.socket,
        cmd: str,
        msg_id: str,
        attachments: list[dict[str, Any]],
    ) -> tuple[str, list[Path], str]:
        """Send 202 and receive all attachments into temp files.

        Returns:
            ("ok", temp_paths, "") -> all sizes & hashes matched
            ("hash_mismatch", [], reason) -> all bytes read, at least one hash wrong; keep conn open
            ("abort", [], reason) -> timeout or disconnect; close connection
        """
        send_message(sock, make_response(cmd, 202, msg_id=msg_id))
        temp_paths: list[Path] = []
        mismatch_reason: str | None = None
        prev_timeout = sock.gettimeout()
        sock.settimeout(TRANSFER_TIMEOUT)

        try:
            for att in attachments:
                temp_path = self.storage.create_temp_path()
                temp_paths.append(temp_path)
                actual_hash = recv_file(sock, att["size"], temp_path)
                if actual_hash != att["sha256"] and mismatch_reason is None:
                    mismatch_reason = (
                        f"SHA-256 mismatch for {att['name']}: "
                        f"expected {att['sha256']}, got {actual_hash}"
                    )
        except (TimeoutError, ConnectionError, OSError) as exc:
            _cleanup_files(temp_paths)
            logger.error("Attachment transfer aborted for msg_id=%s (%s): %s", msg_id, cmd, exc)
            return "abort", [], str(exc)
        finally:
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass

        if mismatch_reason is not None:
            _cleanup_files(temp_paths)
            logger.warning("Attachment hash mismatch for msg_id=%s: %s", msg_id, mismatch_reason)
            return "hash_mismatch", [], mismatch_reason

        return "ok", temp_paths, ""

    def _handle_send(self, sock: socket.socket, req: dict[str, Any], session: SessionState) -> bool:
        if session.mode != "USER" or session.username is None:
            send_message(sock, make_response("SEND", 403, "Authentication required"))
            return False

        msg_id = req.get("msg_id")
        to_addr = req.get("to")
        subject = req.get("subject")
        body = req.get("body")
        attachments = req.get("attachments")

        if not isinstance(msg_id, str) or not msg_id.strip():
            send_message(sock, make_response("SEND", 400, "Invalid msg_id"))
            return False
        parsed_to = _parse_email_address(to_addr)
        if parsed_to is None:
            send_message(sock, make_response("SEND", 400, "Invalid recipient address", msg_id=msg_id))
            return False
        if not isinstance(subject, str) or not isinstance(body, str):
            send_message(sock, make_response("SEND", 400, "subject and body must be strings", msg_id=msg_id))
            return False
        valid_att, att_err = _validate_attachments(attachments)
        if not valid_att:
            send_message(sock, make_response("SEND", 400, att_err, msg_id=msg_id))
            return False

        to_user, to_domain = parsed_to
        sender = f"{session.username}@{self.domain}"
        recipient = f"{to_user}@{to_domain}"

        # Local delivery
        if to_domain == self.domain:
            if not self.storage.user_exists(to_user):
                send_message(sock, make_response("SEND", 550, "Recipient not found", msg_id=msg_id))
                return False

            temp_paths: list[Path] = []
            try:
                if attachments:
                    status, temp_paths, reason = self._receive_attachments(sock, "SEND", msg_id, attachments)
                    if status == "abort":
                        return True
                    if status == "hash_mismatch":
                        send_message(sock, make_response("SEND", 451, reason, msg_id=msg_id))
                        return False

                try:
                    stored = self.storage.store_email(
                        msg_id=msg_id,
                        owner_user=to_user,
                        sender=sender,
                        recipient=recipient,
                        subject=subject,
                        body=body,
                        attachments=attachments,
                        temp_files=temp_paths,
                    )
                except MessageIdConflictError as exc:
                    send_message(sock, make_response("SEND", 409, str(exc), msg_id=msg_id))
                    return False
                except OSError as exc:
                    logger.error("Storage error during SEND msg_id=%s: %s", msg_id, exc)
                    send_message(sock, make_response("SEND", 451, "Storage failure", msg_id=msg_id))
                    return False

                logger.info("Local SEND msg_id=%s from=%s to=%s stored=%s", msg_id, sender, recipient, stored)
                send_message(sock, make_response("SEND", 200, msg_id=msg_id))
                return False
            finally:
                _cleanup_files(temp_paths)

        # Remote delivery via DNS + RELAY
        if self.dns_client is None:
            send_message(sock, make_response("SEND", 451, "Name server not configured", msg_id=msg_id))
            return False

        try:
            self.dns_client.resolve_mx(to_domain)
        except DNSPermanentError as exc:
            send_message(sock, make_response("SEND", 550, str(exc), msg_id=msg_id))
            return False
        except DNSTemporaryError as exc:
            send_message(sock, make_response("SEND", 451, str(exc), msg_id=msg_id))
            return False

        temp_paths = []
        try:
            if attachments:
                status, temp_paths, reason = self._receive_attachments(sock, "SEND", msg_id, attachments)
                if status == "abort":
                    return True
                if status == "hash_mismatch":
                    send_message(sock, make_response("SEND", 451, reason, msg_id=msg_id))
                    return False

            code, reason = relay_email(
                dns_client=self.dns_client,
                source_domain=self.domain,
                target_domain=to_domain,
                msg_id=msg_id,
                sender=sender,
                recipient=recipient,
                subject=subject,
                body=body,
                attachments=attachments,
                attachment_paths=temp_paths,
                target_port=self.relay_port,
            )
            _cleanup_files(temp_paths)
            if code == 200:
                send_message(sock, make_response("SEND", 200, msg_id=msg_id))
            else:
                send_message(sock, make_response("SEND", code, reason, msg_id=msg_id))
            return False
        finally:
            _cleanup_files(temp_paths)

    def _handle_relay(self, sock: socket.socket, req: dict[str, Any], session: SessionState) -> bool:
        if session.mode != "SERVER" or session.peer_domain is None:
            send_message(sock, make_response("RELAY", 403, "HELLO required before RELAY"))
            return False

        msg_id = req.get("msg_id")
        from_addr = req.get("from")
        to_addr = req.get("to")
        subject = req.get("subject")
        body = req.get("body")
        attachments = req.get("attachments")

        if not isinstance(msg_id, str) or not msg_id.strip():
            send_message(sock, make_response("RELAY", 400, "Invalid msg_id"))
            return False
        parsed_from = _parse_email_address(from_addr)
        parsed_to = _parse_email_address(to_addr)
        if parsed_from is None or parsed_to is None:
            send_message(sock, make_response("RELAY", 400, "Invalid sender or recipient address", msg_id=msg_id))
            return False
        if not isinstance(subject, str) or not isinstance(body, str):
            send_message(sock, make_response("RELAY", 400, "subject and body must be strings", msg_id=msg_id))
            return False
        valid_att, att_err = _validate_attachments(attachments)
        if not valid_att:
            send_message(sock, make_response("RELAY", 400, att_err, msg_id=msg_id))
            return False

        from_user, from_domain = parsed_from
        to_user, to_domain = parsed_to
        if from_domain != session.peer_domain:
            send_message(
                sock,
                make_response(
                    "RELAY",
                    403,
                    f"Sender domain {from_domain} does not match HELLO domain {session.peer_domain}",
                    msg_id=msg_id,
                ),
            )
            return False

        if to_domain != self.domain or not self.storage.user_exists(to_user):
            send_message(sock, make_response("RELAY", 550, "Recipient not found", msg_id=msg_id))
            return False

        sender = f"{from_user}@{from_domain}"
        recipient = f"{to_user}@{to_domain}"
        temp_paths: list[Path] = []
        try:
            if attachments:
                status, temp_paths, reason = self._receive_attachments(sock, "RELAY", msg_id, attachments)
                if status == "abort":
                    return True
                if status == "hash_mismatch":
                    send_message(sock, make_response("RELAY", 451, reason, msg_id=msg_id))
                    return False

            try:
                stored = self.storage.store_email(
                    msg_id=msg_id,
                    owner_user=to_user,
                    sender=sender,
                    recipient=recipient,
                    subject=subject,
                    body=body,
                    attachments=attachments,
                    temp_files=temp_paths,
                )
            except MessageIdConflictError as exc:
                send_message(sock, make_response("RELAY", 409, str(exc), msg_id=msg_id))
                return False
            except OSError as exc:
                logger.error("Storage error during RELAY msg_id=%s: %s", msg_id, exc)
                send_message(sock, make_response("RELAY", 451, "Storage failure", msg_id=msg_id))
                return False

            logger.info("RELAY stored=%s msg_id=%s from=%s to=%s", stored, msg_id, sender, recipient)
            send_message(sock, make_response("RELAY", 250, msg_id=msg_id))
            return False
        finally:
            _cleanup_files(temp_paths)
