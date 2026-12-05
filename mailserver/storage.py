"""Persistent SQLite and attachment file storage for MiniMail."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

PBKDF2_ITERATIONS = 100_000
SALT_BYTES = 16


class DuplicateUserError(Exception):
    """Raised when registering a username that already exists."""


class MessageIdConflictError(Exception):
    """Raised when a msg_id was previously delivered with different content."""


class DuplicateDeliveryInfo:
    """Sentinel result describing an identical repeat delivery."""


def _canonical_content(
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    attachments: list[dict[str, Any]],
) -> str:
    """Serialize canonical email fields + attachment metadata for idempotency checks."""
    normalized_attachments = [
        {
            "name": att["name"],
            "size": att["size"],
            "sha256": att["sha256"],
        }
        for att in attachments
    ]
    payload = {
        "from": sender,
        "to": recipient,
        "subject": subject,
        "body": body,
        "attachments": normalized_attachments,
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)


class MailStorage:
    """Thread-safe persistent store for user accounts, mailboxes, and delivery history."""

    def __init__(self, data_dir: str | os.PathLike[str]) -> None:
        self.data_dir = Path(data_dir)
        self.attachments_dir = self.data_dir / "attachments"
        self.tmp_dir = self.data_dir / "tmp"
        self.db_path = self.data_dir / "mail.db"

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.attachments_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS deliveries (
                    msg_id TEXT PRIMARY KEY,
                    content_digest TEXT NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS emails (
                    msg_id TEXT PRIMARY KEY,
                    owner_user TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    attachments_json TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (owner_user) REFERENCES users(username)
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create_temp_path(self) -> Path:
        """Allocate a unique temporary file path inside tmp_dir."""
        return self.tmp_dir / f"{uuid.uuid4().hex}.part"

    def register_user(self, username: str, password: str) -> None:
        """Create a new user with per-user random salt and PBKDF2-HMAC-SHA256 hash."""
        salt = os.urandom(SALT_BYTES)
        pw_hash = _hash_password(password, salt)
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
                    (username, salt, pw_hash),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise DuplicateUserError(f"User {username!r} already exists") from exc

    def verify_user(self, username: str, password: str) -> bool:
        """Verify username and password in constant time."""
        with self._lock:
            row = self._conn.execute(
                "SELECT salt, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None:
            return False
        candidate = _hash_password(password, bytes(row["salt"]))
        return hmac.compare_digest(candidate, bytes(row["password_hash"]))

    def user_exists(self, username: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        return row is not None

    def check_delivery_status(
        self,
        msg_id: str,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        attachments: list[dict[str, Any]],
    ) -> str:
        """Return 'new', 'duplicate', or 'conflict' for a given msg_id and content."""
        canonical = _canonical_content(sender, recipient, subject, body, attachments)
        content_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        with self._lock:
            row = self._conn.execute(
                "SELECT content_digest FROM deliveries WHERE msg_id = ?",
                (msg_id,),
            ).fetchone()
        if row is None:
            return "new"
        if hmac.compare_digest(str(row["content_digest"]), content_digest):
            return "duplicate"
        return "conflict"

    def store_email(
        self,
        msg_id: str,
        owner_user: str,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        attachments: list[dict[str, Any]],
        temp_files: list[Path] | None = None,
    ) -> bool:
        """Persist email and move verified temp attachments into permanent storage.

        Returns True if newly stored, False if identical msg_id was already delivered.
        Raises MessageIdConflictError if msg_id exists with different content.
        """
        canonical = _canonical_content(sender, recipient, subject, body, attachments)
        content_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        clean_meta = [
            {
                "name": att["name"],
                "size": att["size"],
                "sha256": att["sha256"],
            }
            for att in attachments
        ]
        attachments_json = json.dumps(clean_meta, ensure_ascii=False, separators=(",", ":"))

        msg_attach_dir = self.attachments_dir / msg_id
        moved_files = False

        with self._lock:
            existing = self._conn.execute(
                "SELECT content_digest FROM deliveries WHERE msg_id = ?",
                (msg_id,),
            ).fetchone()
            if existing is not None:
                if hmac.compare_digest(str(existing["content_digest"]), content_digest):
                    return False
                raise MessageIdConflictError(
                    f"Message ID {msg_id!r} already delivered with different content"
                )

            if temp_files:
                msg_attach_dir.mkdir(parents=True, exist_ok=True)
                for idx, temp_path in enumerate(temp_files):
                    dest_path = msg_attach_dir / f"{idx}_{clean_meta[idx]['name']}"
                    shutil.move(str(temp_path), str(dest_path))
                moved_files = True

            try:
                self._conn.execute(
                    "INSERT INTO deliveries (msg_id, content_digest) VALUES (?, ?)",
                    (msg_id, content_digest),
                )
                self._conn.execute(
                    """
                    INSERT INTO emails (
                        msg_id, owner_user, sender, recipient, subject, body, attachments_json, is_read
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        msg_id,
                        owner_user,
                        sender,
                        recipient,
                        subject,
                        body,
                        attachments_json,
                    ),
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                if moved_files and msg_attach_dir.exists():
                    shutil.rmtree(msg_attach_dir, ignore_errors=True)
                raise
        return True

    def list_emails(self, owner_user: str) -> list[dict[str, Any]]:
        """List summary entries for `owner_user` without changing read status."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT msg_id, sender, recipient, subject, is_read
                FROM emails
                WHERE owner_user = ?
                ORDER BY rowid ASC
                """,
                (owner_user,),
            ).fetchall()
        return [
            {
                "msg_id": row["msg_id"],
                "from": row["sender"],
                "to": row["recipient"],
                "subject": row["subject"],
                "read": bool(row["is_read"]),
            }
            for row in rows
        ]

    def fetch_email(self, owner_user: str, msg_id: str) -> tuple[dict[str, Any], list[Path]] | None:
        """Fetch full email, mark `read = true`, and return (mail_dict, attachment_paths)."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT msg_id, sender, recipient, subject, body, attachments_json
                FROM emails
                WHERE owner_user = ? AND msg_id = ?
                """,
                (owner_user, msg_id),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE emails SET is_read = 1 WHERE owner_user = ? AND msg_id = ?",
                (owner_user, msg_id),
            )
            self._conn.commit()

        attachments = json.loads(row["attachments_json"])
        attachment_paths = [
            self.attachments_dir / msg_id / f"{idx}_{att['name']}"
            for idx, att in enumerate(attachments)
        ]
        mail = {
            "msg_id": row["msg_id"],
            "from": row["sender"],
            "to": row["recipient"],
            "subject": row["subject"],
            "body": row["body"],
            "attachments": attachments,
            "read": True,
        }
        return mail, attachment_paths

    def delete_email(self, owner_user: str, msg_id: str) -> bool:
        """Delete an email from `owner_user`'s mailbox while keeping `deliveries` history."""
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM emails WHERE owner_user = ? AND msg_id = ?",
                (owner_user, msg_id),
            )
            self._conn.commit()
            deleted = cursor.rowcount > 0

        if deleted:
            msg_attach_dir = self.attachments_dir / msg_id
            if msg_attach_dir.exists():
                shutil.rmtree(msg_attach_dir, ignore_errors=True)
        return deleted
