"""Tests for Phase 2: RFC 1035 NameServer, TTL caching, and cross-domain RELAY."""

from __future__ import annotations

import socket
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from client.__main__ import MiniMailClient
from mailserver.dns_client import DNSClient, DNSPermanentError, DNSTemporaryError, QTYPE_A, QTYPE_MX
from mailserver.protocol import recv_message, send_message
from mailserver.server import MailServer
from mailserver.storage import MailStorage
from nameserver.__main__ import NameServer


class TestPhase2DNSAndRelay(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.zone_file = self.base / "zones.txt"
        self.zone_file.write_text(
            "\n".join(
                [
                    "a.test MX 30 10 mail.a.test",
                    "mail.a.test A 30 127.0.0.1",
                    "b.test MX 30 10 mail.b.test",
                    "mail.b.test A 30 127.0.0.1",
                    "short.test MX 1 10 mail.short.test",
                    "mail.short.test A 1 127.0.0.1",
                ]
            ),
            encoding="utf-8",
        )

        self.nameserver = NameServer(self.zone_file, host="127.0.0.1", port=0)
        self.ns_thread = threading.Thread(target=self.nameserver.serve_forever, daemon=True)
        self.ns_thread.start()

        self.storage_a = MailStorage(self.base / "a")
        self.storage_b = MailStorage(self.base / "b")
        self.dns_a = DNSClient("127.0.0.1", port=self.nameserver.port, timeout=0.5, max_retries=2)
        self.dns_b = DNSClient("127.0.0.1", port=self.nameserver.port, timeout=0.5, max_retries=2)

        self.server_b = MailServer(
            domain="b.test",
            storage=self.storage_b,
            dns_client=self.dns_b,
            host="127.0.0.1",
            port=0,
        )
        self.b_thread = threading.Thread(target=self.server_b.serve_forever, daemon=True)
        self.b_thread.start()

        self.server_a = MailServer(
            domain="a.test",
            storage=self.storage_a,
            dns_client=self.dns_a,
            host="127.0.0.1",
            port=0,
            relay_port=self.server_b.port,
        )
        self.a_thread = threading.Thread(target=self.server_a.serve_forever, daemon=True)
        self.a_thread.start()

    def tearDown(self) -> None:
        self.server_a.stop()
        self.server_b.stop()
        self.nameserver.stop()
        self.a_thread.join(timeout=2.0)
        self.b_thread.join(timeout=2.0)
        self.ns_thread.join(timeout=2.0)
        self.storage_a.close()
        self.storage_b.close()
        self.tmp_dir.cleanup()

    def test_dns_queries_cache_ttl_and_errors(self) -> None:
        client = DNSClient("127.0.0.1", port=self.nameserver.port, timeout=0.5, max_retries=2)
        self.assertEqual(client.resolve_mx("b.test"), "127.0.0.1")

        # Verify TTL cache works even while nameserver has record removed in memory
        mx = client.query("short.test", QTYPE_MX)
        self.assertEqual(mx, [(10, "mail.short.test")])
        self.nameserver.records.pop(("short.test", "MX"))
        self.assertEqual(client.query("short.test", QTYPE_MX), [(10, "mail.short.test")])

        # Wait past TTL=1s -> cache expires and fresh query sees empty records -> DNSPermanentError
        time.sleep(1.15)
        with self.assertRaises(DNSPermanentError):
            client.query("short.test", QTYPE_MX)

        # NXDOMAIN
        with self.assertRaises(DNSPermanentError):
            client.query("unknown.test", QTYPE_A)

        # Unreachable nameserver -> DNSTemporaryError (451)
        dead_dns = DNSClient("127.0.0.1", port=1, timeout=0.1, max_retries=1)
        with self.assertRaises(DNSTemporaryError):
            dead_dns.resolve_mx("b.test")

    def test_cross_domain_relay_outage_idempotency_and_errors(self) -> None:
        # Register users on a.test and b.test
        ca = MiniMailClient("127.0.0.1", self.server_a.port)
        ca.connect()
        self.assertEqual(ca.register("alice", "pw-a")["code"], 200)
        self.assertEqual(ca.login("alice", "pw-a")["code"], 200)

        cb = MiniMailClient("127.0.0.1", self.server_b.port)
        cb.connect()
        self.assertEqual(cb.register("bob", "pw-b")["code"], 200)
        self.assertEqual(cb.login("bob", "pw-b")["code"], 200)

        try:
            # Non-existent domain -> 550
            self.assertEqual(ca.send_email("nobody@missing.test", "S", "B")["code"], 550)
            # Non-existent user on b.test -> 550
            self.assertEqual(ca.send_email("nobody@b.test", "S", "B")["code"], 550)

            # Stop server_b -> SEND must return 451 immediately and client preserves msg_id
            b_port = self.server_b.port
            self.server_b.stop()
            self.b_thread.join(timeout=2.0)

            outage_resp = ca.send_email("bob@b.test", "Cross", "Hello Bob!")
            self.assertEqual(outage_resp["code"], 451)
            self.assertIsNotNone(ca.last_failed_send)
            saved_msg_id = ca.last_failed_send.msg_id

            # Restart server_b on same port & resend with same msg_id -> 200
            self.server_b = MailServer(
                domain="b.test",
                storage=self.storage_b,
                dns_client=self.dns_b,
                host="127.0.0.1",
                port=b_port,
            )
            self.b_thread = threading.Thread(target=self.server_b.serve_forever, daemon=True)
            self.b_thread.start()

            retry_resp = ca.resend_last()
            self.assertEqual(retry_resp["code"], 200)

            # Check bob's inbox has exactly 1 email
            cb.close()
            cb = MiniMailClient("127.0.0.1", b_port)
            cb.connect()
            self.assertEqual(cb.login("bob", "pw-b")["code"], 200)
            msgs = cb.list_emails()["messages"]
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0]["msg_id"], saved_msg_id)
            self.assertEqual(msgs[0]["from"], "alice@a.test")

            # Direct RELAY protocol checks on server_b
            with socket.create_connection(("127.0.0.1", b_port), timeout=2.0) as raw_sock:
                # RELAY before HELLO -> 403
                send_message(
                    raw_sock,
                    {
                        "type": "RELAY",
                        "msg_id": str(uuid.uuid4()),
                        "from": "alice@a.test",
                        "to": "bob@b.test",
                        "subject": "X",
                        "body": "Y",
                        "attachments": [],
                    },
                )
                self.assertEqual(recv_message(raw_sock)["code"], 403)

                # HELLO a.test -> 200
                send_message(raw_sock, {"type": "HELLO", "domain": "a.test"})
                self.assertEqual(recv_message(raw_sock)["code"], 200)

                # Mismatched sender domain -> 403
                send_message(
                    raw_sock,
                    {
                        "type": "RELAY",
                        "msg_id": str(uuid.uuid4()),
                        "from": "eve@evil.test",
                        "to": "bob@b.test",
                        "subject": "X",
                        "body": "Y",
                        "attachments": [],
                    },
                )
                self.assertEqual(recv_message(raw_sock)["code"], 403)

                # Repeat identical RELAY -> 250 without creating duplicate
                send_message(
                    raw_sock,
                    {
                        "type": "RELAY",
                        "msg_id": saved_msg_id,
                        "from": "alice@a.test",
                        "to": "bob@b.test",
                        "subject": "Cross",
                        "body": "Hello Bob!",
                        "attachments": [],
                    },
                )
                self.assertEqual(recv_message(raw_sock)["code"], 250)

                # Same msg_id with different subject -> 409
                send_message(
                    raw_sock,
                    {
                        "type": "RELAY",
                        "msg_id": saved_msg_id,
                        "from": "alice@a.test",
                        "to": "bob@b.test",
                        "subject": "Tampered",
                        "body": "Hello Bob!",
                        "attachments": [],
                    },
                )
                self.assertEqual(recv_message(raw_sock)["code"], 409)

            self.assertEqual(len(cb.list_emails()["messages"]), 1)
        finally:
            ca.close()
            cb.close()


if __name__ == "__main__":
    unittest.main()
