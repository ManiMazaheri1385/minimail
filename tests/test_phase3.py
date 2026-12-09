"""Tests for Phase 3: attachments, SHA-256 verification, timeouts, and disconnects."""

from __future__ import annotations

import hashlib
import os
import socket
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from client.__main__ import MiniMailClient
from mailserver.dns_client import DNSClient
from mailserver.protocol import TRANSFER_TIMEOUT, recv_message, send_message
from mailserver.server import MailServer
from mailserver.storage import MailStorage
from nameserver.__main__ import NameServer


class TestPhase3Attachments(unittest.TestCase):
    def setUp(self) -> None:
        self.assertEqual(TRANSFER_TIMEOUT, 10.0)
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        zone_file = self.base / "zones.txt"
        zone_file.write_text(
            "a.test MX 30 10 mail.a.test\n"
            "mail.a.test A 30 127.0.0.1\n"
            "b.test MX 30 10 mail.b.test\n"
            "mail.b.test A 30 127.0.0.1\n",
            encoding="utf-8",
        )

        self.ns = NameServer(zone_file, host="127.0.0.1", port=0)
        self.ns_thread = threading.Thread(target=self.ns.serve_forever, daemon=True)
        self.ns_thread.start()

        self.storage_a = MailStorage(self.base / "a")
        self.storage_b = MailStorage(self.base / "b")
        dns_a = DNSClient("127.0.0.1", port=self.ns.port)
        dns_b = DNSClient("127.0.0.1", port=self.ns.port)

        self.server_b = MailServer("b.test", self.storage_b, dns_b, host="127.0.0.1", port=0)
        self.b_thread = threading.Thread(target=self.server_b.serve_forever, daemon=True)
        self.b_thread.start()

        self.server_a = MailServer(
            "a.test",
            self.storage_a,
            dns_a,
            host="127.0.0.1",
            port=0,
            relay_port=self.server_b.port,
        )
        self.a_thread = threading.Thread(target=self.server_a.serve_forever, daemon=True)
        self.a_thread.start()

        self.ca = MiniMailClient("127.0.0.1", self.server_a.port)
        self.ca.connect()
        self.ca.register("alice", "pw-a")
        self.ca.login("alice", "pw-a")

        self.cb = MiniMailClient("127.0.0.1", self.server_b.port)
        self.cb.connect()
        self.cb.register("bob", "pw-b")
        self.cb.login("bob", "pw-b")

    def tearDown(self) -> None:
        self.ca.close()
        self.cb.close()
        self.server_a.stop()
        self.server_b.stop()
        self.ns.stop()
        self.a_thread.join(timeout=2.0)
        self.b_thread.join(timeout=2.0)
        self.ns_thread.join(timeout=2.0)
        self.storage_a.close()
        self.storage_b.close()
        self.tmp_dir.cleanup()

    def test_one_mib_and_empty_attachment_cross_domain(self) -> None:
        one_mib_path = self.base / "sample_1mib.bin"
        payload = os.urandom(1_048_576)
        one_mib_path.write_bytes(payload)
        expected_hash = hashlib.sha256(payload).hexdigest()

        empty_path = self.base / "empty.txt"
        empty_path.write_bytes(b"")

        resp = self.ca.send_email(
            "bob@b.test",
            "1 MiB + empty",
            "Please check attachments",
            attachments=[one_mib_path, empty_path],
        )
        self.assertEqual(resp["code"], 200)

        listed = self.cb.list_emails()
        self.assertEqual(len(listed["messages"]), 1)
        msg_id = listed["messages"][0]["msg_id"]

        out_dir = self.base / "downloads"
        fetched, saved = self.cb.fetch_email(msg_id, out_dir=out_dir)
        self.assertEqual(fetched["code"], 200)
        self.assertEqual(len(saved), 2)
        self.assertEqual(saved[0].stat().st_size, 1_048_576)
        self.assertEqual(hashlib.sha256(saved[0].read_bytes()).hexdigest(), expected_hash)
        self.assertEqual(saved[1].stat().st_size, 0)

    def test_bad_sha256_returns_451_and_keeps_connection_open(self) -> None:
        msg_id = str(uuid.uuid4())
        with socket.create_connection(("127.0.0.1", self.server_a.port), timeout=3.0) as sock:
            send_message(sock, {"type": "LOGIN", "user": "alice", "password": "pw-a"})
            self.assertEqual(recv_message(sock)["code"], 200)

            send_message(
                sock,
                {
                    "type": "SEND",
                    "msg_id": msg_id,
                    "to": "alice@a.test",
                    "subject": "Bad hash",
                    "body": "Should fail",
                    "attachments": [
                        {"name": "first.bin", "size": 5, "sha256": "0" * 64},
                        {
                            "name": "second.bin",
                            "size": 3,
                            "sha256": hashlib.sha256(b"abc").hexdigest(),
                        },
                    ],
                },
            )
            self.assertEqual(recv_message(sock)["code"], 202)
            sock.sendall(b"12345abc")

            resp = recv_message(sock)
            self.assertEqual(resp["code"], 451)

            # Connection must remain open and usable for subsequent LIST
            send_message(sock, {"type": "LIST"})
            list_resp = recv_message(sock)
            self.assertEqual(list_resp["code"], 200)
            self.assertEqual(list_resp["messages"], [])

        # Temp directory must be empty
        self.assertEqual(list(self.storage_a.tmp_dir.iterdir()), [])

    def test_truncated_upload_times_out_and_closes_connection(self) -> None:
        with patch("mailserver.server.TRANSFER_TIMEOUT", 0.35):
            msg_id = str(uuid.uuid4())
            with socket.create_connection(("127.0.0.1", self.server_a.port), timeout=3.0) as sock:
                send_message(sock, {"type": "LOGIN", "user": "alice", "password": "pw-a"})
                self.assertEqual(recv_message(sock)["code"], 200)

                send_message(
                    sock,
                    {
                        "type": "SEND",
                        "msg_id": msg_id,
                        "to": "alice@a.test",
                        "subject": "Incomplete",
                        "body": "Truncated",
                        "attachments": [
                            {"name": "partial.bin", "size": 100, "sha256": "a" * 64}
                        ],
                    },
                )
                self.assertEqual(recv_message(sock)["code"], 202)
                sock.sendall(b"only-10-by")

                # Server should close connection after timeout without delivering email
                sock.settimeout(2.0)
                trailing = sock.recv(1024)
                self.assertEqual(trailing, b"")

        self.assertEqual(self.ca.list_emails()["messages"], [])
        self.assertEqual(list(self.storage_a.tmp_dir.iterdir()), [])

    def test_mid_transfer_disconnect_cleanup(self) -> None:
        msg_id = str(uuid.uuid4())
        sock = socket.create_connection(("127.0.0.1", self.server_a.port), timeout=2.0)
        send_message(sock, {"type": "LOGIN", "user": "alice", "password": "pw-a"})
        self.assertEqual(recv_message(sock)["code"], 200)
        send_message(
            sock,
            {
                "type": "SEND",
                "msg_id": msg_id,
                "to": "alice@a.test",
                "subject": "Drop",
                "body": "Drop",
                "attachments": [{"name": "drop.bin", "size": 5000, "sha256": "b" * 64}],
            },
        )
        self.assertEqual(recv_message(sock)["code"], 202)
        sock.sendall(b"partial")
        sock.close()

        # Give server thread a brief moment to clean up
        threading.Event().wait(0.15)
        self.assertEqual(self.ca.list_emails()["messages"], [])
        self.assertEqual(list(self.storage_a.tmp_dir.iterdir()), [])

    def test_mid_relay_disconnect_returns_451(self) -> None:
        # Mock destination server that accepts HELLO, replies 202 to RELAY, then closes abruptly
        fake_dest = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        fake_dest.bind(("127.0.0.1", 0))
        fake_dest.listen(4)
        fake_port = fake_dest.getsockname()[1]

        def serve_and_drop() -> None:
            conn, _ = fake_dest.accept()
            with conn:
                hello = recv_message(conn)
                if hello.get("type") == "HELLO":
                    send_message(conn, {"type": "HELLO", "code": 200})
                relay = recv_message(conn)
                if relay.get("type") == "RELAY":
                    send_message(conn, {"type": "RELAY", "code": 202, "msg_id": relay["msg_id"]})
                    conn.recv(64)
            fake_dest.close()

        t = threading.Thread(target=serve_and_drop, daemon=True)
        t.start()

        sample = self.base / "relay_drop.bin"
        sample.write_bytes(os.urandom(128 * 1024))
        self.server_a.relay_port = fake_port

        resp = self.ca.send_email(
            "bob@b.test",
            "Mid-relay drop",
            "Should return 451",
            attachments=[sample],
        )
        t.join(timeout=2.0)
        self.assertEqual(resp["code"], 451)
        self.assertEqual(list(self.storage_a.tmp_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
