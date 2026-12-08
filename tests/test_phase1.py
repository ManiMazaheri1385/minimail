"""Tests for Phase 1: framing, auth, mailbox CRUD, persistence, and concurrency."""

from __future__ import annotations

import socket
import struct
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

from client.__main__ import MiniMailClient
from mailserver.protocol import (
    MAX_PAYLOAD,
    InvalidFrameLengthError,
    InvalidPayloadError,
    encode_message,
    recv_message,
    send_message,
)
from mailserver.server import MailServer
from mailserver.storage import MailStorage


class TestFramingProtocol(unittest.TestCase):
    def setUp(self) -> None:
        self.server_sock, self.client_sock = socket.socketpair()
        self.server_sock.settimeout(2.0)
        self.client_sock.settimeout(2.0)

    def tearDown(self) -> None:
        self.server_sock.close()
        self.client_sock.close()

    def test_roundtrip_ascii_and_persian_utf8(self) -> None:
        msg = {"type": "SEND", "subject": "سلام دنیا", "body": "متن آزمایشی ایمیل"}
        send_message(self.client_sock, msg)
        self.assertEqual(recv_message(self.server_sock), msg)

    def test_fragmented_single_byte_delivery(self) -> None:
        msg = {"type": "LOGIN", "user": "alice", "password": "secret"}
        raw = encode_message(msg)

        def send_in_pieces() -> None:
            for i in range(len(raw)):
                self.client_sock.sendall(raw[i : i + 1])

        t = threading.Thread(target=send_in_pieces, daemon=True)
        t.start()
        received = recv_message(self.server_sock)
        t.join(timeout=2.0)
        self.assertEqual(received, msg)

    def test_coalesced_back_to_back_messages(self) -> None:
        msg1 = {"type": "LIST"}
        msg2 = {"type": "QUIT"}
        self.client_sock.sendall(encode_message(msg1) + encode_message(msg2))
        self.assertEqual(recv_message(self.server_sock), msg1)
        self.assertEqual(recv_message(self.server_sock), msg2)

    def test_invalid_frame_lengths(self) -> None:
        self.client_sock.sendall(struct.pack("!I", 0))
        with self.assertRaises(InvalidFrameLengthError):
            recv_message(self.server_sock)

        self.client_sock.sendall(struct.pack("!I", MAX_PAYLOAD + 1))
        with self.assertRaises(InvalidFrameLengthError):
            recv_message(self.server_sock)

    def test_invalid_json_and_non_object_preserves_stream(self) -> None:
        bad_payload = b"{not-json"
        non_dict = b"[1,2,3]"
        good_msg = {"type": "QUIT"}

        self.client_sock.sendall(
            struct.pack("!I", len(bad_payload))
            + bad_payload
            + struct.pack("!I", len(non_dict))
            + non_dict
            + encode_message(good_msg)
        )

        with self.assertRaises(InvalidPayloadError):
            recv_message(self.server_sock)
        with self.assertRaises(InvalidPayloadError):
            recv_message(self.server_sock)
        self.assertEqual(recv_message(self.server_sock), good_msg)


class TestSingleServerPhase1(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp_dir.name)
        self._start_server()

    def tearDown(self) -> None:
        self._stop_server()
        self.tmp_dir.cleanup()

    def _start_server(self) -> None:
        self.storage = MailStorage(self.data_dir)
        self.server = MailServer(
            domain="a.test",
            storage=self.storage,
            host="127.0.0.1",
            port=0,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _stop_server(self) -> None:
        self.server.stop()
        self.thread.join(timeout=2.0)
        self.storage.close()

    def test_auth_mailbox_errors_and_persistence(self) -> None:
        c1 = MiniMailClient("127.0.0.1", self.server.port)
        c1.connect()
        try:
            # Commands before login -> 403
            self.assertEqual(c1.list_emails()["code"], 403)

            # Invalid command -> ERROR 400
            assert c1.sock is not None
            send_message(c1.sock, {"type": "BOGUS"})
            err = recv_message(c1.sock)
            self.assertEqual(err["type"], "ERROR")
            self.assertEqual(err["code"], 400)

            # Register & duplicate register
            self.assertEqual(c1.register("alice", "alice-pw")["code"], 200)
            self.assertEqual(c1.register("alice", "other")["code"], 409)
            self.assertEqual(c1.register("bob", "bob-pw")["code"], 200)
            self.assertEqual(c1.register("bad@name", "pw")["code"], 400)

            # Bad password -> 401, then valid login -> 200, repeat login -> 403
            self.assertEqual(c1.login("alice", "wrong")["code"], 401)
            self.assertEqual(c1.login("alice", "alice-pw")["code"], 200)
            self.assertEqual(c1.login("alice", "alice-pw")["code"], 403)

            # Send mail to bob
            msg_id = str(uuid.uuid4())
            resp = c1.send_email("bob@a.test", "سلام", "Hi Bob", msg_id=msg_id)
            self.assertEqual(resp["code"], 200)

            # Duplicate msg_id with same content -> 200, with different content -> 409
            self.assertEqual(c1.send_email("bob@a.test", "سلام", "Hi Bob", msg_id=msg_id)["code"], 200)
            self.assertEqual(c1.send_email("bob@a.test", "Changed", "Hi Bob", msg_id=msg_id)["code"], 409)
            self.assertEqual(c1.quit()["code"], 200)
        finally:
            c1.close()

        # Bob logs in, lists (unread), fetches (becomes read)
        c2 = MiniMailClient("127.0.0.1", self.server.port)
        c2.connect()
        try:
            self.assertEqual(c2.login("bob", "bob-pw")["code"], 200)
            listed = c2.list_emails()
            self.assertEqual(listed["code"], 200)
            self.assertEqual(len(listed["messages"]), 1)
            self.assertIs(listed["messages"][0]["read"], False)
            self.assertEqual(listed["messages"][0]["from"], "alice@a.test")

            fetched, _ = c2.fetch_email(msg_id)
            self.assertEqual(fetched["code"], 200)
            self.assertIs(fetched["mail"]["read"], True)
            self.assertEqual(fetched["mail"]["body"], "Hi Bob")
            self.assertEqual(c2.quit()["code"], 200)
        finally:
            c2.close()

        # Alice cannot fetch or delete Bob's email -> 404
        c3 = MiniMailClient("127.0.0.1", self.server.port)
        c3.connect()
        try:
            self.assertEqual(c3.login("alice", "alice-pw")["code"], 200)
            self.assertEqual(c3.fetch_email(msg_id)[0]["code"], 404)
            self.assertEqual(c3.delete_email(msg_id)["code"], 404)
            self.assertEqual(c3.quit()["code"], 200)
        finally:
            c3.close()

        # Restart server -> verify persistence of users, emails, and read=True
        self._stop_server()
        self._start_server()

        c4 = MiniMailClient("127.0.0.1", self.server.port)
        c4.connect()
        try:
            self.assertEqual(c4.login("bob", "bob-pw")["code"], 200)
            listed_after = c4.list_emails()
            self.assertEqual(len(listed_after["messages"]), 1)
            self.assertIs(listed_after["messages"][0]["read"], True)

            # Delete email -> disappears from LIST, subsequent FETCH/DELETE -> 404
            self.assertEqual(c4.delete_email(msg_id)["code"], 200)
            self.assertEqual(c4.list_emails()["messages"], [])
            self.assertEqual(c4.fetch_email(msg_id)[0]["code"], 404)
            self.assertEqual(c4.delete_email(msg_id)["code"], 404)

            # Even after delete, re-sending same msg_id with different content -> 409
            self.assertEqual(c4.send_email("bob@a.test", "Tamper", "Hi Bob", msg_id=msg_id)["code"], 409)
            self.assertEqual(c4.quit()["code"], 200)
        finally:
            c4.close()

    def test_concurrency_five_plus_clients(self) -> None:
        errors: list[str] = []
        barrier = threading.Barrier(6)

        def worker(idx: int) -> None:
            client = MiniMailClient("127.0.0.1", self.server.port)
            try:
                client.connect()
                barrier.wait(timeout=5.0)
                user = f"user{idx}"
                if client.register(user, "pw123")["code"] != 200:
                    errors.append(f"{user} register failed")
                if client.login(user, "pw123")["code"] != 200:
                    errors.append(f"{user} login failed")
                if client.send_email(f"{user}@a.test", f"sub-{idx}", f"body-{idx}")["code"] != 200:
                    errors.append(f"{user} send failed")
                listed = client.list_emails()
                if listed["code"] != 200 or len(listed["messages"]) != 1:
                    errors.append(f"{user} list failed: {listed}")
                client.quit()
            except Exception as exc:
                errors.append(f"worker {idx} raised: {exc}")
            finally:
                client.close()

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
