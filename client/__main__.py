"""Command-line client and reusable client API for MiniMail."""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import socket
import struct
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HEADER_FORMAT = "!I"
HEADER_SIZE = 4
MAX_PAYLOAD = 1_048_576
FILE_CHUNK_SIZE = 64 * 1024
TRANSFER_TIMEOUT = 10.0


def _reject_nan_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {value}")


def recv_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data.extend(chunk)
    return bytes(data)


def send_message(sock: socket.socket, message: dict[str, Any]) -> None:
    payload = json.dumps(
        message,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if not 0 < len(payload) <= MAX_PAYLOAD:
        raise ValueError("Invalid frame length")
    sock.sendall(struct.pack(HEADER_FORMAT, len(payload)) + payload)


def recv_message(sock: socket.socket) -> dict[str, Any]:
    header = recv_exact(sock, HEADER_SIZE)
    length = struct.unpack(HEADER_FORMAT, header)[0]
    if not 0 < length <= MAX_PAYLOAD:
        raise ValueError(f"Invalid frame length: {length}")
    payload = recv_exact(sock, length)
    msg = json.loads(payload.decode("utf-8"), parse_constant=_reject_nan_constant)
    if not isinstance(msg, dict):
        raise ValueError("Expected JSON object")
    return msg


def compute_attachment_meta(file_path: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(FILE_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return {"name": file_path.name, "size": size, "sha256": digest.hexdigest()}


def send_file(sock: socket.socket, file_path: Path) -> None:
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(FILE_CHUNK_SIZE)
            if not chunk:
                break
            sock.sendall(chunk)


def recv_file(sock: socket.socket, size: int, temp_path: Path) -> str:
    digest = hashlib.sha256()
    remaining = size
    with temp_path.open("wb") as fh:
        while remaining > 0:
            chunk = sock.recv(min(FILE_CHUNK_SIZE, remaining))
            if not chunk:
                raise ConnectionError("Connection closed during download")
            fh.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


@dataclass
class PendingSend:
    msg_id: str
    to: str
    subject: str
    body: str
    attachment_paths: list[Path]


class MiniMailClient:
    """Stateful TCP client for interacting with a MiniMail server."""

    def __init__(self, host: str = "127.0.0.1", port: int = 2525, timeout: float = 15.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self.last_failed_send: PendingSend | None = None

    def connect(self) -> None:
        if self.sock is not None:
            return
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _require_conn(self) -> socket.socket:
        if self.sock is None:
            self.connect()
        assert self.sock is not None
        return self.sock

    def reconnect(self) -> None:
        self.close()
        self.connect()

    def _send_and_recv(self, payload: dict[str, Any]) -> dict[str, Any]:
        sock = self._require_conn()
        try:
            send_message(sock, payload)
            return recv_message(sock)
        except (TimeoutError, ConnectionError, OSError, ValueError):
            self.close()
            raise

    def register(self, user: str, password: str) -> dict[str, Any]:
        return self._send_and_recv({"type": "REGISTER", "user": user, "password": password})

    def login(self, user: str, password: str) -> dict[str, Any]:
        return self._send_and_recv({"type": "LOGIN", "user": user, "password": password})

    def send_email(
        self,
        to: str,
        subject: str,
        body: str,
        attachments: list[str | Path] | None = None,
        msg_id: str | None = None,
    ) -> dict[str, Any]:
        sock = self._require_conn()
        att_paths = [Path(p) for p in (attachments or [])]
        for path in att_paths:
            if not path.is_file():
                raise FileNotFoundError(f"Attachment not found: {path}")

        use_msg_id = msg_id or str(uuid.uuid4())
        att_meta = [compute_attachment_meta(p) for p in att_paths]
        pending = PendingSend(
            msg_id=use_msg_id,
            to=to,
            subject=subject,
            body=body,
            attachment_paths=att_paths,
        )

        try:
            send_message(
                sock,
                {
                    "type": "SEND",
                    "msg_id": use_msg_id,
                    "to": to,
                    "subject": subject,
                    "body": body,
                    "attachments": att_meta,
                },
            )
            resp = recv_message(sock)
            if att_paths:
                if resp.get("code") != 202:
                    if resp.get("code") == 451:
                        self.last_failed_send = pending
                    return resp
                for path in att_paths:
                    send_file(sock, path)
                resp = recv_message(sock)

            if resp.get("code") == 451:
                self.last_failed_send = pending
            elif resp.get("code") == 200:
                self.last_failed_send = None
            return resp
        except (TimeoutError, ConnectionError, OSError):
            self.last_failed_send = pending
            self.close()
            raise

    def resend_last(self) -> dict[str, Any]:
        if self.last_failed_send is None:
            raise ValueError("No failed 451 send to retry")
        p = self.last_failed_send
        return self.send_email(
            to=p.to,
            subject=p.subject,
            body=p.body,
            attachments=p.attachment_paths,
            msg_id=p.msg_id,
        )

    def list_emails(self) -> dict[str, Any]:
        return self._send_and_recv({"type": "LIST"})

    def fetch_email(self, msg_id: str, out_dir: str | Path = "downloads") -> tuple[dict[str, Any], list[Path]]:
        sock = self._require_conn()
        try:
            send_message(sock, {"type": "FETCH", "msg_id": msg_id})
            resp = recv_message(sock)
        except (TimeoutError, ConnectionError, OSError, ValueError):
            self.close()
            raise
        if resp.get("code") != 200:
            return resp, []

        mail = resp.get("mail", {})
        attachments = mail.get("attachments", [])
        if not attachments:
            return resp, []

        dest_dir = Path(out_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        temp_paths: list[Path] = []
        final_paths: list[Path] = []
        mismatch_error: str | None = None
        prev_timeout = sock.gettimeout()
        sock.settimeout(TRANSFER_TIMEOUT)

        try:
            for idx, att in enumerate(attachments):
                safe_name = Path(att["name"]).name
                temp_path = dest_dir / f".{msg_id}_{idx}_{safe_name}.part"
                temp_paths.append(temp_path)
                actual_hash = recv_file(sock, int(att["size"]), temp_path)
                if actual_hash != att["sha256"] and mismatch_error is None:
                    mismatch_error = (
                        f"SHA-256 mismatch for {safe_name}: expected {att['sha256']}, got {actual_hash}"
                    )
            if mismatch_error is not None:
                raise ValueError(mismatch_error)
            for idx, att in enumerate(attachments):
                safe_name = Path(att["name"]).name
                final_path = dest_dir / safe_name
                temp_paths[idx].replace(final_path)
                final_paths.append(final_path)
            return resp, final_paths
        except (TimeoutError, ConnectionError, OSError):
            for tp in temp_paths:
                tp.unlink(missing_ok=True)
            self.close()
            raise
        except Exception:
            for tp in temp_paths:
                tp.unlink(missing_ok=True)
            raise
        finally:
            if self.sock is not None:
                try:
                    self.sock.settimeout(prev_timeout)
                except OSError:
                    pass

    def delete_email(self, msg_id: str) -> dict[str, Any]:
        return self._send_and_recv({"type": "DELETE", "msg_id": msg_id})

    def quit(self) -> dict[str, Any]:
        if self.sock is None:
            return {"type": "QUIT", "code": 200}
        try:
            send_message(self.sock, {"type": "QUIT"})
            return recv_message(self.sock)
        finally:
            self.close()


def _print_help() -> None:
    print(
        "\nCommands:\n"
        "  register <user> <password>\n"
        "  login <user> <password>\n"
        "  send <to> <subject> <body> [--attach <path> ...]\n"
        "  resend                         (retry last failed 451 send with same msg_id)\n"
        "  list\n"
        "  fetch <msg_id> [--out <dir>]\n"
        "  delete <msg_id>\n"
        "  reconnect\n"
        "  quit\n"
    )


def run_cli(host: str, port: int, out_dir: str) -> None:
    client = MiniMailClient(host=host, port=port)
    try:
        client.connect()
        print(f"Connected to MiniMail server at {host}:{port}. Type 'help' for commands.")
    except OSError as exc:
        print(f"Failed to connect to {host}:{port}: {exc}")
        sys.exit(1)

    while True:
        try:
            raw = input("minimail> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            try:
                client.quit()
            except Exception:
                pass
            break

        if not raw:
            continue
        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            print(f"Parse error: {exc}")
            continue

        cmd = parts[0].lower()
        args = parts[1:]

        try:
            if cmd == "help":
                _print_help()
            elif cmd == "register" and len(args) == 2:
                print(json.dumps(client.register(args[0], args[1]), ensure_ascii=False, indent=2))
            elif cmd == "login" and len(args) == 2:
                print(json.dumps(client.login(args[0], args[1]), ensure_ascii=False, indent=2))
            elif cmd == "send" and len(args) >= 3:
                to, subject, body = args[0], args[1], args[2]
                attachments: list[str] = []
                i = 3
                while i < len(args):
                    if args[i] == "--attach" and i + 1 < len(args):
                        attachments.append(args[i + 1])
                        i += 2
                    else:
                        raise ValueError(f"Unexpected send argument: {args[i]}")
                resp = client.send_email(to, subject, body, attachments)
                print(json.dumps(resp, ensure_ascii=False, indent=2))
            elif cmd == "resend":
                resp = client.resend_last()
                print(json.dumps(resp, ensure_ascii=False, indent=2))
            elif cmd == "list":
                resp = client.list_emails()
                print(json.dumps(resp, ensure_ascii=False, indent=2))
            elif cmd == "fetch" and len(args) >= 1:
                msg_id = args[0]
                target_out = out_dir
                if len(args) == 3 and args[1] == "--out":
                    target_out = args[2]
                resp, saved = client.fetch_email(msg_id, out_dir=target_out)
                print(json.dumps(resp, ensure_ascii=False, indent=2))
                for p in saved:
                    print(f"Saved attachment: {p}")
            elif cmd == "delete" and len(args) == 1:
                print(json.dumps(client.delete_email(args[0]), ensure_ascii=False, indent=2))
            elif cmd == "reconnect":
                client.reconnect()
                print(f"Reconnected to {host}:{port}")
            elif cmd in ("quit", "exit"):
                print(json.dumps(client.quit(), ensure_ascii=False, indent=2))
                break
            else:
                print("Invalid command or arguments. Type 'help' for usage.")
        except Exception as exc:
            print(f"Error: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="MiniMail CLI Client")
    parser.add_argument("--host", default="127.0.0.1", help="Mail server host")
    parser.add_argument("--port", type=int, default=2525, help="Mail server port")
    parser.add_argument("--out", default="downloads", help="Default directory for downloaded attachments")
    args = parser.parse_args()
    run_cli(args.host, args.port, args.out)


if __name__ == "__main__":
    main()
