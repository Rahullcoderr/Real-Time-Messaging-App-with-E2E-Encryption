"""
SQLite-backed storage for user directory + message history.

The server never sees plaintext, only encrypted blobs, so storing a
message is just persisting ciphertext + nonce + wrapped key alongside
routing metadata. A single connection is shared across client-handler
threads, guarded by a lock (SQLite allows this with check_same_thread
disabled) -- simple and fine for course-project throughput.
"""

import sqlite3
import threading
import time


class Database:
    def __init__(self, db_path: str = "fastchat.db"):
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def _init_schema(self):
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    public_key TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    wrapped_key TEXT NOT NULL,
                    sent_at REAL NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient, delivered)"
            )

    def upsert_user(self, username: str, public_key_pem: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO users(username, public_key, created_at) VALUES (?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET public_key = excluded.public_key
                """,
                (username, public_key_pem, time.time()),
            )

    def get_public_key(self, username: str):
        with self._lock:
            row = self._conn.execute(
                "SELECT public_key FROM users WHERE username = ?", (username,)
            ).fetchone()
        return row[0] if row else None

    def list_users(self):
        with self._lock:
            rows = self._conn.execute("SELECT username FROM users ORDER BY username").fetchall()
        return [r[0] for r in rows]

    def store_message(self, sender, recipient, ciphertext, nonce, wrapped_key, delivered: bool):
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO messages(sender, recipient, ciphertext, nonce, wrapped_key, sent_at, delivered)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sender, recipient, ciphertext, nonce, wrapped_key, time.time(), int(delivered)),
            )

    def fetch_undelivered(self, recipient: str):
        with self._lock, self._conn:
            rows = self._conn.execute(
                """
                SELECT id, sender, ciphertext, nonce, wrapped_key, sent_at FROM messages
                WHERE recipient = ? AND delivered = 0
                ORDER BY sent_at
                """,
                (recipient,),
            ).fetchall()
            if rows:
                self._conn.executemany(
                    "UPDATE messages SET delivered = 1 WHERE id = ?", [(r[0],) for r in rows]
                )
        return [
            {
                "sender": r[1],
                "ciphertext": r[2],
                "nonce": r[3],
                "wrapped_key": r[4],
                "sent_at": r[5],
            }
            for r in rows
        ]
