"""
Database management for Self-Destructing Secret Pastebin.
Supports zero-dependency SQLite (WAL mode) by default and an optional durable
Google Cloud Firestore REST backend (STORAGE_BACKEND=firestore).
"""

import contextlib
import hashlib
import hmac
import json
import os
import random
import secrets as py_secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Protocol, Tuple
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

RECEIPT_TTL_SECONDS = 259200  # 72 hours
UNFINALIZED_CHUNK_TTL_SECONDS = 600  # 10 minutes
CHUNK_DRAIN_GRACE_SECONDS = 600  # 10 minutes
MAX_CHUNKS = 50


class PayloadTooLargeError(ValueError):
    """Raised when an encrypted payload exceeds the backend storage limit."""


class ConcurrencyConflictError(RuntimeError):
    """Raised when optimistic concurrency retries exhaust under heavy contention."""


class SecretStore(Protocol):
    """Storage interface implemented by SQLite and Firestore secret backends."""

    backend_name: str

    def save_secret(
        self,
        secret_id: str,
        ciphertext: str,
        iv: str,
        salt: Optional[str] = None,
        max_views: int = 1,
        ttl_seconds: int = 3600,
        receipt: bool = False,
    ) -> Dict[str, Any]: ...

    def get_meta(self, secret_id: str) -> Optional[Dict[str, Any]]: ...

    def consume_secret(self, secret_id: str) -> Optional[Dict[str, Any]]: ...

    def revoke_secret(self, secret_id: str, delete_token: str) -> str: ...

    def get_receipt(self, secret_id: str, status_token: str) -> Tuple[str, Optional[Dict[str, Any]]]: ...

    def init_chunked_secret(
        self,
        secret_id: str,
        ciphertext: str,
        iv: str,
        total_chunks: int,
        salt: Optional[str] = None,
        max_views: int = 1,
        ttl_seconds: int = 3600,
        receipt: bool = False,
    ) -> Dict[str, Any]: ...

    def put_chunk(
        self,
        secret_id: str,
        index: int,
        ciphertext: str,
        iv: str,
        upload_token: str,
    ) -> str: ...

    def finalize_chunked_secret(
        self,
        secret_id: str,
        upload_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]: ...

    def get_chunk(
        self,
        secret_id: str,
        index: int,
        chunk_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]: ...

    def complete_chunks(self, secret_id: str, chunk_token: str) -> str: ...

    def create_drop(
        self,
        drop_id: str,
        pub_fingerprint: str,
        ttl_seconds: int = 3600,
    ) -> Dict[str, Any]: ...

    def get_drop_meta(self, drop_id: str) -> Optional[Dict[str, Any]]: ...

    def submit_drop(
        self,
        drop_id: str,
        write_token: str,
        ciphertext: str,
        iv: str,
        ephemeral_pub: str,
    ) -> str: ...

    def consume_drop(
        self,
        drop_id: str,
        read_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]: ...

    def revoke_drop(self, drop_id: str, read_token: str) -> str: ...

    def purge_expired(self) -> int: ...


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _hash_delete_token(token: str) -> str:
    return _hash_token(token)


class _FirestoreTimestamp:
    """Wrapper to encode an epoch-seconds value as a Firestore timestampValue."""

    def __init__(self, epoch_seconds: int):
        self.iso = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SecretDB:
    backend_name = "sqlite"

    def __init__(self, db_path: str = "secrets.db"):
        self.db_path = db_path
        db_dir = os.path.dirname(os.path.abspath(self.db_path))
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self._init_db()

    @contextlib.contextmanager
    def get_db(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA secure_delete=ON;")
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self):
        with self.get_db() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA secure_delete=ON;")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS secrets (
                    id TEXT PRIMARY KEY,
                    ciphertext TEXT NOT NULL,
                    iv TEXT NOT NULL,
                    salt TEXT,
                    max_views INTEGER NOT NULL DEFAULT 1,
                    views_count INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    delete_token_hash TEXT,
                    status_token_hash TEXT,
                    chunked INTEGER NOT NULL DEFAULT 0,
                    total_chunks INTEGER NOT NULL DEFAULT 0,
                    finalized INTEGER NOT NULL DEFAULT 1,
                    ttl_seconds INTEGER NOT NULL DEFAULT 3600,
                    upload_token_hash TEXT
                );
            """)
            # Migrate existing tables created before new columns existed
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(secrets)").fetchall()}
            migrations = {
                "delete_token_hash": "ALTER TABLE secrets ADD COLUMN delete_token_hash TEXT;",
                "status_token_hash": "ALTER TABLE secrets ADD COLUMN status_token_hash TEXT;",
                "chunked": "ALTER TABLE secrets ADD COLUMN chunked INTEGER NOT NULL DEFAULT 0;",
                "total_chunks": "ALTER TABLE secrets ADD COLUMN total_chunks INTEGER NOT NULL DEFAULT 0;",
                "finalized": "ALTER TABLE secrets ADD COLUMN finalized INTEGER NOT NULL DEFAULT 1;",
                "ttl_seconds": "ALTER TABLE secrets ADD COLUMN ttl_seconds INTEGER NOT NULL DEFAULT 3600;",
                "upload_token_hash": "ALTER TABLE secrets ADD COLUMN upload_token_hash TEXT;",
            }
            for col_name, ddl in migrations.items():
                if col_name not in cols:
                    conn.execute(ddl)

            conn.execute("CREATE INDEX IF NOT EXISTS idx_secrets_expires ON secrets(expires_at);")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS secret_chunks (
                    secret_id TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    ciphertext TEXT NOT NULL,
                    iv TEXT NOT NULL,
                    PRIMARY KEY (secret_id, chunk_index)
                );
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS secret_chunk_tokens (
                    token_hash TEXT PRIMARY KEY,
                    secret_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_chunk_tokens_secret ON secret_chunk_tokens(secret_id);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_chunk_tokens_expires ON secret_chunk_tokens(expires_at);")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS receipts (
                    id TEXT PRIMARY KEY,
                    status_token_hash TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    finalized_at INTEGER,
                    receipt_expires_at INTEGER NOT NULL
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_receipts_expires ON receipts(receipt_expires_at);")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS drops (
                    id TEXT PRIMARY KEY,
                    pub_fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    write_token_hash TEXT,
                    read_token_hash TEXT NOT NULL,
                    ciphertext TEXT,
                    iv TEXT,
                    ephemeral_pub TEXT,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_drops_expires ON drops(expires_at);")
            conn.commit()

    def _delete_secret_and_chunks_sqlite(self, cursor: sqlite3.Cursor, secret_id: str) -> None:
        cursor.execute("DELETE FROM secret_chunks WHERE secret_id = ?", (secret_id,))
        cursor.execute("DELETE FROM secret_chunk_tokens WHERE secret_id = ?", (secret_id,))
        cursor.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))

    def _mark_receipt_sqlite(
        self,
        cursor: sqlite3.Cursor,
        secret_id: str,
        outcome: str,
        finalized_at: int,
    ) -> None:
        receipt_expires_at = finalized_at + RECEIPT_TTL_SECONDS
        cursor.execute(
            """
            UPDATE receipts
            SET outcome = ?, finalized_at = ?, receipt_expires_at = ?
            WHERE id = ? AND outcome = 'active'
            """,
            (outcome, finalized_at, receipt_expires_at, secret_id),
        )

    def save_secret(
        self,
        secret_id: str,
        ciphertext: str,
        iv: str,
        salt: Optional[str] = None,
        max_views: int = 1,
        ttl_seconds: int = 3600,
        receipt: bool = False,
    ) -> Dict[str, Any]:
        """Saves an encrypted secret with view limits, expiration, and revocation/receipt tokens."""
        now = int(time.time())
        expires_at = now + ttl_seconds
        delete_token = py_secrets.token_urlsafe(24)
        delete_token_hash = _hash_token(delete_token)

        status_token: Optional[str] = None
        status_token_hash: Optional[str] = None
        if receipt:
            status_token = py_secrets.token_urlsafe(24)
            status_token_hash = _hash_token(status_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                cursor.execute(
                    """
                    INSERT INTO secrets (
                        id, ciphertext, iv, salt, max_views, views_count,
                        expires_at, created_at, delete_token_hash, status_token_hash,
                        chunked, total_chunks, finalized, ttl_seconds, upload_token_hash
                    )
                    VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 0, 0, 1, ?, NULL)
                    """,
                    (
                        secret_id,
                        ciphertext,
                        iv,
                        salt,
                        max_views,
                        expires_at,
                        now,
                        delete_token_hash,
                        status_token_hash,
                        ttl_seconds,
                    ),
                )
                if status_token_hash:
                    cursor.execute(
                        """
                        INSERT INTO receipts (
                            id, status_token_hash, outcome, expires_at, finalized_at, receipt_expires_at
                        )
                        VALUES (?, ?, 'active', ?, NULL, ?)
                        """,
                        (secret_id, status_token_hash, expires_at, expires_at + RECEIPT_TTL_SECONDS),
                    )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

        res: Dict[str, Any] = {
            "id": secret_id,
            "expires_at": expires_at,
            "max_views": max_views,
            "delete_token": delete_token,
        }
        if status_token is not None:
            res["status_token"] = status_token
        return res

    def get_meta(self, secret_id: str) -> Optional[Dict[str, Any]]:
        """Checks if a finalized secret exists and is valid without burning it."""
        now = int(time.time())
        with self.get_db() as conn:
            row = conn.execute(
                """
                SELECT id, salt, max_views, views_count, expires_at, chunked, total_chunks, finalized
                FROM secrets WHERE id = ?
                """,
                (secret_id,),
            ).fetchone()
            if not row:
                return None

            if row["expires_at"] <= now:
                cursor = conn.cursor()
                cursor.execute("BEGIN IMMEDIATE")
                try:
                    fresh = cursor.execute(
                        "SELECT views_count, max_views, expires_at, status_token_hash FROM secrets WHERE id = ?",
                        (secret_id,),
                    ).fetchone()
                    if fresh and fresh["expires_at"] <= now:
                        if fresh["status_token_hash"] and fresh["views_count"] < fresh["max_views"]:
                            self._mark_receipt_sqlite(cursor, secret_id, "expired", fresh["expires_at"])
                        self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                return None

            if not row["finalized"]:
                return None

            if row["views_count"] >= row["max_views"]:
                if not row["chunked"]:
                    conn.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))
                    conn.commit()
                return None

            return {
                "id": row["id"],
                "requires_passphrase": bool(row["salt"]),
                "views_left": row["max_views"] - row["views_count"],
                "max_views": row["max_views"],
                "expires_at": row["expires_at"],
                "chunked": bool(row["chunked"]),
                "total_chunks": int(row["total_chunks"] or 0),
            }

    def consume_secret(self, secret_id: str) -> Optional[Dict[str, Any]]:
        """
        Atomically increments views and retrieves ciphertext.
        Burns (deletes) non-chunked secrets immediately when max_views is reached,
        or issues a draining chunk_read_token for chunked secrets.
        """
        now = int(time.time())
        with self.get_db() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute("BEGIN IMMEDIATE")
                row = cursor.execute(
                    """
                    SELECT id, ciphertext, iv, salt, max_views, views_count, expires_at,
                           status_token_hash, chunked, total_chunks, finalized
                    FROM secrets WHERE id = ?
                    """,
                    (secret_id,),
                ).fetchone()

                if not row:
                    conn.rollback()
                    return None

                if row["expires_at"] <= now:
                    if row["status_token_hash"] and row["views_count"] < row["max_views"]:
                        self._mark_receipt_sqlite(cursor, secret_id, "expired", row["expires_at"])
                    self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                    conn.commit()
                    return None

                if not row["finalized"]:
                    conn.rollback()
                    return None

                if row["views_count"] >= row["max_views"]:
                    if not row["chunked"]:
                        self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                        conn.commit()
                    else:
                        conn.rollback()
                    return None

                new_views = row["views_count"] + 1
                views_left = row["max_views"] - new_views
                burned = views_left <= 0
                is_chunked = bool(row["chunked"])

                chunk_read_token: Optional[str] = None
                if is_chunked:
                    chunk_read_token = py_secrets.token_urlsafe(24)
                    token_hash = _hash_token(chunk_read_token)
                    token_exp = now + CHUNK_DRAIN_GRACE_SECONDS
                    cursor.execute(
                        "DELETE FROM secret_chunk_tokens WHERE secret_id = ? AND expires_at <= ?",
                        (secret_id, now),
                    )
                    cursor.execute(
                        "INSERT INTO secret_chunk_tokens (token_hash, secret_id, expires_at) VALUES (?, ?, ?)",
                        (token_hash, secret_id, token_exp),
                    )
                    if burned:
                        if row["status_token_hash"]:
                            self._mark_receipt_sqlite(cursor, secret_id, "consumed", now)
                        cursor.execute(
                            "UPDATE secrets SET views_count = ?, expires_at = ? WHERE id = ?",
                            (new_views, token_exp, secret_id),
                        )
                    else:
                        cursor.execute(
                            "UPDATE secrets SET views_count = ? WHERE id = ?",
                            (new_views, secret_id),
                        )
                else:
                    if burned:
                        if row["status_token_hash"]:
                            self._mark_receipt_sqlite(cursor, secret_id, "consumed", now)
                        cursor.execute("DELETE FROM secrets WHERE id = ?", (secret_id,))
                    else:
                        cursor.execute(
                            "UPDATE secrets SET views_count = ? WHERE id = ?",
                            (new_views, secret_id),
                        )

                conn.commit()

                out: Dict[str, Any] = {
                    "id": row["id"],
                    "ciphertext": row["ciphertext"],
                    "iv": row["iv"],
                    "salt": row["salt"],
                    "views_left": max(0, views_left),
                    "burned": burned,
                    "chunked": is_chunked,
                }
                if is_chunked:
                    out["total_chunks"] = int(row["total_chunks"] or 0)
                    out["chunk_read_token"] = chunk_read_token
                return out
            except Exception:
                conn.rollback()
                raise

    def revoke_secret(self, secret_id: str, delete_token: str) -> str:
        """
        Early-revokes an unburned secret when presented with the matching creator delete_token.
        Returns 'ok', 'forbidden', or 'not_found'.
        """
        if not delete_token:
            return "forbidden"
        now = int(time.time())
        candidate_hash = _hash_token(delete_token)
        with self.get_db() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute("BEGIN IMMEDIATE")
                row = cursor.execute(
                    """
                    SELECT id, delete_token_hash, status_token_hash, views_count, max_views, expires_at
                    FROM secrets WHERE id = ?
                    """,
                    (secret_id,),
                ).fetchone()
                if not row:
                    conn.rollback()
                    return "not_found"
                if row["views_count"] >= row["max_views"]:
                    conn.rollback()
                    return "not_found"
                stored_hash = row["delete_token_hash"] or ""
                if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                    conn.rollback()
                    return "forbidden"
                if row["expires_at"] <= now:
                    if row["status_token_hash"]:
                        self._mark_receipt_sqlite(cursor, secret_id, "expired", row["expires_at"])
                    self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                    conn.commit()
                    return "not_found"
                if row["status_token_hash"]:
                    self._mark_receipt_sqlite(cursor, secret_id, "revoked", now)
                self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                conn.commit()
                return "ok"
            except Exception:
                conn.rollback()
                raise

    def get_receipt(self, secret_id: str, status_token: str) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Returns ('ok', receipt_dict), ('forbidden', None), or ('not_found', None)."""
        if not status_token:
            return "forbidden", None
        now = int(time.time())
        candidate_hash = _hash_token(status_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute("BEGIN IMMEDIATE")
                rec = cursor.execute(
                    """
                    SELECT id, status_token_hash, outcome, expires_at, finalized_at, receipt_expires_at
                    FROM receipts WHERE id = ?
                    """,
                    (secret_id,),
                ).fetchone()
                if not rec:
                    conn.rollback()
                    return "not_found", None
                if not hmac.compare_digest(rec["status_token_hash"], candidate_hash):
                    conn.rollback()
                    return "forbidden", None
                if rec["receipt_expires_at"] <= now:
                    cursor.execute("DELETE FROM receipts WHERE id = ?", (secret_id,))
                    conn.commit()
                    return "not_found", None

                outcome = rec["outcome"]
                if outcome == "active":
                    sec = cursor.execute(
                        "SELECT max_views, views_count, expires_at FROM secrets WHERE id = ?",
                        (secret_id,),
                    ).fetchone()
                    if sec and sec["expires_at"] > now and sec["views_count"] < sec["max_views"]:
                        conn.rollback()
                        return "ok", {
                            "id": secret_id,
                            "outcome": "active",
                            "views_left": sec["max_views"] - sec["views_count"],
                            "expires_at": sec["expires_at"],
                        }
                    # Secret expired lazily before purger ran
                    finalized_at = sec["expires_at"] if sec else rec["expires_at"]
                    if finalized_at > now:
                        finalized_at = now
                    receipt_exp = finalized_at + RECEIPT_TTL_SECONDS
                    if sec:
                        self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                    if receipt_exp <= now:
                        cursor.execute("DELETE FROM receipts WHERE id = ?", (secret_id,))
                        conn.commit()
                        return "not_found", None
                    cursor.execute(
                        "UPDATE receipts SET outcome = 'expired', finalized_at = ?, receipt_expires_at = ? WHERE id = ?",
                        (finalized_at, receipt_exp, secret_id),
                    )
                    conn.commit()
                    return "ok", {
                        "id": secret_id,
                        "outcome": "expired",
                        "finalized_at": finalized_at,
                    }

                conn.rollback()
                return "ok", {
                    "id": secret_id,
                    "outcome": outcome,
                    "finalized_at": rec["finalized_at"],
                }
            except Exception:
                conn.rollback()
                raise

    def init_chunked_secret(
        self,
        secret_id: str,
        ciphertext: str,
        iv: str,
        total_chunks: int,
        salt: Optional[str] = None,
        max_views: int = 1,
        ttl_seconds: int = 3600,
        receipt: bool = False,
    ) -> Dict[str, Any]:
        now = int(time.time())
        unfinalized_expires_at = now + UNFINALIZED_CHUNK_TTL_SECONDS
        upload_token = py_secrets.token_urlsafe(24)
        delete_token = py_secrets.token_urlsafe(24)
        upload_token_hash = _hash_token(upload_token)
        delete_token_hash = _hash_token(delete_token)

        status_token: Optional[str] = None
        status_token_hash: Optional[str] = None
        if receipt:
            status_token = py_secrets.token_urlsafe(24)
            status_token_hash = _hash_token(status_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                cursor.execute(
                    """
                    INSERT INTO secrets (
                        id, ciphertext, iv, salt, max_views, views_count,
                        expires_at, created_at, delete_token_hash, status_token_hash,
                        chunked, total_chunks, finalized, ttl_seconds, upload_token_hash
                    )
                    VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 1, ?, 0, ?, ?)
                    """,
                    (
                        secret_id,
                        ciphertext,
                        iv,
                        salt,
                        max_views,
                        unfinalized_expires_at,
                        now,
                        delete_token_hash,
                        status_token_hash,
                        total_chunks,
                        ttl_seconds,
                        upload_token_hash,
                    ),
                )
                if status_token_hash:
                    cursor.execute(
                        """
                        INSERT INTO receipts (
                            id, status_token_hash, outcome, expires_at, finalized_at, receipt_expires_at
                        )
                        VALUES (?, ?, 'active', ?, NULL, ?)
                        """,
                        (
                            secret_id,
                            status_token_hash,
                            unfinalized_expires_at,
                            unfinalized_expires_at + RECEIPT_TTL_SECONDS,
                        ),
                    )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

        res: Dict[str, Any] = {
            "id": secret_id,
            "upload_token": upload_token,
            "delete_token": delete_token,
            "expires_at": unfinalized_expires_at,
            "max_views": max_views,
            "total_chunks": total_chunks,
        }
        if status_token is not None:
            res["status_token"] = status_token
        return res

    def put_chunk(
        self,
        secret_id: str,
        index: int,
        ciphertext: str,
        iv: str,
        upload_token: str,
    ) -> str:
        if not upload_token:
            return "forbidden"
        now = int(time.time())
        candidate_hash = _hash_token(upload_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                row = cursor.execute(
                    """
                    SELECT upload_token_hash, chunked, total_chunks, finalized, expires_at, status_token_hash
                    FROM secrets WHERE id = ?
                    """,
                    (secret_id,),
                ).fetchone()
                if not row or not row["chunked"]:
                    conn.rollback()
                    return "not_found"
                stored_hash = row["upload_token_hash"] or ""
                if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                    conn.rollback()
                    return "forbidden"
                if row["expires_at"] <= now:
                    if row["status_token_hash"]:
                        self._mark_receipt_sqlite(cursor, secret_id, "expired", row["expires_at"])
                    self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                    conn.commit()
                    return "not_found"
                if row["finalized"]:
                    conn.rollback()
                    return "conflict"
                if index < 0 or index >= int(row["total_chunks"]):
                    conn.rollback()
                    return "bad_index"

                cursor.execute(
                    """
                    INSERT INTO secret_chunks (secret_id, chunk_index, ciphertext, iv)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(secret_id, chunk_index)
                    DO UPDATE SET ciphertext = excluded.ciphertext, iv = excluded.iv
                    """,
                    (secret_id, index, ciphertext, iv),
                )
                conn.commit()
                return "ok"
            except Exception:
                conn.rollback()
                raise

    def finalize_chunked_secret(
        self,
        secret_id: str,
        upload_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not upload_token:
            return "forbidden", None
        now = int(time.time())
        candidate_hash = _hash_token(upload_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                row = cursor.execute(
                    """
                    SELECT upload_token_hash, chunked, total_chunks, finalized, expires_at,
                           ttl_seconds, max_views, status_token_hash
                    FROM secrets WHERE id = ?
                    """,
                    (secret_id,),
                ).fetchone()
                if not row or not row["chunked"]:
                    conn.rollback()
                    return "not_found", None
                stored_hash = row["upload_token_hash"] or ""
                if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                    conn.rollback()
                    return "forbidden", None
                if row["expires_at"] <= now:
                    if row["status_token_hash"]:
                        self._mark_receipt_sqlite(cursor, secret_id, "expired", row["expires_at"])
                    self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                    conn.commit()
                    return "not_found", None
                if row["finalized"]:
                    conn.rollback()
                    return "conflict", None

                total_chunks = int(row["total_chunks"])
                present = {
                    int(r["chunk_index"])
                    for r in cursor.execute(
                        "SELECT chunk_index FROM secret_chunks WHERE secret_id = ?",
                        (secret_id,),
                    ).fetchall()
                }
                missing = [i for i in range(total_chunks) if i not in present]
                if missing:
                    conn.rollback()
                    return "incomplete", {"missing": missing}

                real_expires_at = now + int(row["ttl_seconds"])
                cursor.execute(
                    """
                    UPDATE secrets
                    SET finalized = 1, expires_at = ?, upload_token_hash = NULL
                    WHERE id = ?
                    """,
                    (real_expires_at, secret_id),
                )
                if row["status_token_hash"]:
                    cursor.execute(
                        """
                        UPDATE receipts
                        SET expires_at = ?, receipt_expires_at = ?
                        WHERE id = ?
                        """,
                        (real_expires_at, real_expires_at + RECEIPT_TTL_SECONDS, secret_id),
                    )
                conn.commit()
                return "ok", {
                    "id": secret_id,
                    "ready": True,
                    "expires_at": real_expires_at,
                    "max_views": int(row["max_views"]),
                }
            except Exception:
                conn.rollback()
                raise

    def get_chunk(
        self,
        secret_id: str,
        index: int,
        chunk_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not chunk_token:
            return "forbidden", None
        now = int(time.time())
        token_hash = _hash_token(chunk_token)

        with self.get_db() as conn:
            tok = conn.execute(
                "SELECT secret_id, expires_at FROM secret_chunk_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not tok or tok["secret_id"] != secret_id:
                sec = conn.execute("SELECT id FROM secrets WHERE id = ?", (secret_id,)).fetchone()
                return ("forbidden", None) if sec else ("not_found", None)
            if tok["expires_at"] <= now:
                return "not_found", None

            sec = conn.execute(
                "SELECT chunked, total_chunks, finalized, expires_at FROM secrets WHERE id = ?",
                (secret_id,),
            ).fetchone()
            if not sec or not sec["chunked"] or not sec["finalized"] or sec["expires_at"] <= now:
                return "not_found", None
            if index < 0 or index >= int(sec["total_chunks"]):
                return "bad_index", None

            chunk = conn.execute(
                "SELECT ciphertext, iv FROM secret_chunks WHERE secret_id = ? AND chunk_index = ?",
                (secret_id, index),
            ).fetchone()
            if not chunk:
                return "not_found", None
            return "ok", {
                "index": index,
                "ciphertext": chunk["ciphertext"],
                "iv": chunk["iv"],
            }

    def complete_chunks(self, secret_id: str, chunk_token: str) -> str:
        if not chunk_token:
            return "forbidden"
        now = int(time.time())
        token_hash = _hash_token(chunk_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                tok = cursor.execute(
                    "SELECT secret_id, expires_at FROM secret_chunk_tokens WHERE token_hash = ?",
                    (token_hash,),
                ).fetchone()
                if not tok or tok["secret_id"] != secret_id:
                    sec = cursor.execute("SELECT id FROM secrets WHERE id = ?", (secret_id,)).fetchone()
                    conn.rollback()
                    return "forbidden" if sec else "not_found"

                cursor.execute("DELETE FROM secret_chunk_tokens WHERE token_hash = ?", (token_hash,))
                cursor.execute(
                    "DELETE FROM secret_chunk_tokens WHERE secret_id = ? AND expires_at <= ?",
                    (secret_id, now),
                )

                sec = cursor.execute(
                    "SELECT views_count, max_views FROM secrets WHERE id = ?",
                    (secret_id,),
                ).fetchone()
                if sec and sec["views_count"] >= sec["max_views"]:
                    remaining = cursor.execute(
                        "SELECT COUNT(*) AS cnt FROM secret_chunk_tokens WHERE secret_id = ?",
                        (secret_id,),
                    ).fetchone()["cnt"]
                    if remaining == 0:
                        self._delete_secret_and_chunks_sqlite(cursor, secret_id)
                conn.commit()
                return "ok"
            except Exception:
                conn.rollback()
                raise

    def create_drop(
        self,
        drop_id: str,
        pub_fingerprint: str,
        ttl_seconds: int = 3600,
    ) -> Dict[str, Any]:
        now = int(time.time())
        expires_at = now + ttl_seconds
        write_token = py_secrets.token_urlsafe(24)
        read_token = py_secrets.token_urlsafe(24)
        write_token_hash = _hash_token(write_token)
        read_token_hash = _hash_token(read_token)

        with self.get_db() as conn:
            conn.execute(
                """
                INSERT INTO drops (
                    id, pub_fingerprint, status, write_token_hash, read_token_hash,
                    ciphertext, iv, ephemeral_pub, expires_at, created_at
                )
                VALUES (?, ?, 'open', ?, ?, NULL, NULL, NULL, ?, ?)
                """,
                (drop_id, pub_fingerprint, write_token_hash, read_token_hash, expires_at, now),
            )
            conn.commit()
        return {
            "id": drop_id,
            "write_token": write_token,
            "read_token": read_token,
            "expires_at": expires_at,
        }

    def get_drop_meta(self, drop_id: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self.get_db() as conn:
            row = conn.execute(
                "SELECT id, status, pub_fingerprint, expires_at FROM drops WHERE id = ?",
                (drop_id,),
            ).fetchone()
            if not row:
                return None
            if row["expires_at"] <= now:
                conn.execute("DELETE FROM drops WHERE id = ?", (drop_id,))
                conn.commit()
                return None
            return {
                "id": row["id"],
                "status": row["status"],
                "pub_fingerprint": row["pub_fingerprint"],
                "expires_at": row["expires_at"],
            }

    def submit_drop(
        self,
        drop_id: str,
        write_token: str,
        ciphertext: str,
        iv: str,
        ephemeral_pub: str,
    ) -> str:
        if not write_token:
            return "forbidden"
        now = int(time.time())
        candidate_hash = _hash_token(write_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                row = cursor.execute(
                    "SELECT status, write_token_hash, expires_at FROM drops WHERE id = ?",
                    (drop_id,),
                ).fetchone()
                if not row:
                    conn.rollback()
                    return "not_found"
                if row["expires_at"] <= now:
                    cursor.execute("DELETE FROM drops WHERE id = ?", (drop_id,))
                    conn.commit()
                    return "not_found"
                if row["status"] != "open":
                    # If already filled, check if write_token was cleared or reject
                    stored_hash = row["write_token_hash"] or ""
                    if stored_hash and not hmac.compare_digest(stored_hash, candidate_hash):
                        conn.rollback()
                        return "forbidden"
                    conn.rollback()
                    return "conflict"
                stored_hash = row["write_token_hash"] or ""
                if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                    conn.rollback()
                    return "forbidden"

                cursor.execute(
                    """
                    UPDATE drops
                    SET status = 'filled', ciphertext = ?, iv = ?, ephemeral_pub = ?, write_token_hash = NULL
                    WHERE id = ? AND status = 'open'
                    """,
                    (ciphertext, iv, ephemeral_pub, drop_id),
                )
                if cursor.rowcount == 0:
                    conn.rollback()
                    return "conflict"
                conn.commit()
                return "ok"
            except Exception:
                conn.rollback()
                raise

    def consume_drop(
        self,
        drop_id: str,
        read_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not read_token:
            return "forbidden", None
        now = int(time.time())
        candidate_hash = _hash_token(read_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                row = cursor.execute(
                    """
                    SELECT id, status, read_token_hash, ciphertext, iv, ephemeral_pub, expires_at
                    FROM drops WHERE id = ?
                    """,
                    (drop_id,),
                ).fetchone()
                if not row:
                    conn.rollback()
                    return "not_found", None
                if row["expires_at"] <= now:
                    cursor.execute("DELETE FROM drops WHERE id = ?", (drop_id,))
                    conn.commit()
                    return "not_found", None
                stored_hash = row["read_token_hash"] or ""
                if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                    conn.rollback()
                    return "forbidden", None
                if row["status"] != "filled":
                    conn.rollback()
                    return "conflict", None

                cursor.execute("DELETE FROM drops WHERE id = ?", (drop_id,))
                conn.commit()
                return "ok", {
                    "id": row["id"],
                    "ciphertext": row["ciphertext"],
                    "iv": row["iv"],
                    "ephemeral_pub": row["ephemeral_pub"],
                    "burned": True,
                }
            except Exception:
                conn.rollback()
                raise

    def revoke_drop(self, drop_id: str, read_token: str) -> str:
        if not read_token:
            return "forbidden"
        now = int(time.time())
        candidate_hash = _hash_token(read_token)

        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                row = cursor.execute(
                    "SELECT read_token_hash, expires_at FROM drops WHERE id = ?",
                    (drop_id,),
                ).fetchone()
                if not row:
                    conn.rollback()
                    return "not_found"
                stored_hash = row["read_token_hash"] or ""
                if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                    conn.rollback()
                    return "forbidden"
                cursor.execute("DELETE FROM drops WHERE id = ?", (drop_id,))
                conn.commit()
                if row["expires_at"] <= now:
                    return "not_found"
                return "ok"
            except Exception:
                conn.rollback()
                raise

    def purge_expired(self) -> int:
        """Purges expired secrets, chunks, chunk tokens, receipts, and drops, and truncates WAL."""
        now = int(time.time())
        total_purged = 0
        with self.get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            try:
                expired_secrets = cursor.execute(
                    "SELECT id, status_token_hash, views_count, max_views, expires_at FROM secrets WHERE expires_at <= ?",
                    (now,),
                ).fetchall()

                for row in expired_secrets:
                    sec_id = row["id"]
                    if row["status_token_hash"] and row["views_count"] < row["max_views"]:
                        self._mark_receipt_sqlite(cursor, sec_id, "expired", row["expires_at"])
                    cursor.execute("DELETE FROM secret_chunks WHERE secret_id = ?", (sec_id,))
                    cursor.execute("DELETE FROM secret_chunk_tokens WHERE secret_id = ?", (sec_id,))

                c1 = cursor.execute("DELETE FROM secrets WHERE expires_at <= ?", (now,))
                total_purged += c1.rowcount

                cursor.execute("DELETE FROM secret_chunk_tokens WHERE expires_at <= ?", (now,))
                c2 = cursor.execute("DELETE FROM receipts WHERE receipt_expires_at <= ?", (now,))
                total_purged += c2.rowcount
                c3 = cursor.execute("DELETE FROM drops WHERE expires_at <= ?", (now,))
                total_purged += c3.rowcount

                conn.commit()
            except Exception:
                conn.rollback()
                raise

            if total_purged > 0:
                try:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except Exception:
                    pass

        return total_purged


class FirestoreSecretDB:
    """
    Zero-dependency Google Cloud Firestore REST storage backend.
    Uses optimistic updateTime preconditions on documents:commit so multi-instance
    Cloud Run deployments never double-read or lose state across cold starts.
    """

    backend_name = "firestore"
    _METADATA_BASE = "http://metadata.google.internal/computeMetadata/v1"
    _MAX_CIPHERTEXT_CHARS = 950_000

    def __init__(
        self,
        project_id: Optional[str] = None,
        collection: str = "burnbin_secrets",
        database: str = "(default)",
        emulator_host: Optional[str] = None,
    ):
        self.emulator_host = (emulator_host or os.environ.get("FIRESTORE_EMULATOR_HOST", "")).strip()
        self.project_id = (
            project_id
            or os.environ.get("FIRESTORE_PROJECT")
            or os.environ.get("GOOGLE_CLOUD_PROJECT")
            or os.environ.get("GCP_PROJECT")
            or self._fetch_metadata("/project/project-id")
        )
        if not self.project_id:
            raise RuntimeError("FIRESTORE_PROJECT or Cloud Run metadata project-id is required for Firestore backend.")
        self.collection = collection
        self.chunks_collection = f"{collection}_chunks"
        self.receipts_collection = f"{collection}_receipts"
        self.drops_collection = f"{collection}_drops"
        self.database = database
        self._token_lock = threading.Lock()
        self._cached_token: Optional[str] = None
        self._token_expiry: float = 0.0

    @property
    def _api_origin(self) -> str:
        if self.emulator_host:
            host = self.emulator_host
            if not host.startswith(("http://", "https://")):
                host = f"http://{host}"
            return host.rstrip("/")
        return "https://firestore.googleapis.com"

    @property
    def _db_root(self) -> str:
        return f"projects/{self.project_id}/databases/{self.database}/documents"

    def _doc_name(self, doc_id: str, collection: Optional[str] = None) -> str:
        col = collection or self.collection
        return f"{self._db_root}/{col}/{doc_id}"

    @staticmethod
    def _chunk_doc_id(secret_id: str, index: int) -> str:
        return f"{secret_id}__{index}"

    def _fetch_metadata(self, path: str) -> Optional[str]:
        if self.emulator_host:
            return None
        try:
            req = urllib_request.Request(
                f"{self._METADATA_BASE}{path}",
                headers={"Metadata-Flavor": "Google"},
            )
            with urllib_request.urlopen(req, timeout=3.0) as resp:
                return resp.read().decode("utf-8").strip()
        except Exception:
            return None

    def _get_access_token(self, force_refresh: bool = False) -> Optional[str]:
        if self.emulator_host:
            return "owner"
        env_token = (
            os.environ.get("FIRESTORE_ACCESS_TOKEN")
            or os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN")
        )
        if env_token:
            return env_token.strip()

        with self._token_lock:
            now = time.monotonic()
            if not force_refresh and self._cached_token and now < self._token_expiry:
                return self._cached_token
            if force_refresh:
                self._cached_token = None
                self._token_expiry = 0.0
            raw = self._fetch_metadata("/instance/service-accounts/default/token")
            if not raw:
                return None
            data = json.loads(raw)
            token = data.get("access_token")
            expires_in = int(data.get("expires_in", 300))
            if token:
                self._cached_token = token
                self._token_expiry = time.monotonic() + max(30, expires_in - 60)
            return token

    def _invalidate_cached_token(self) -> None:
        with self._token_lock:
            self._cached_token = None
            self._token_expiry = 0.0

    def _request_json(self, method: str, url: str, payload: Optional[Dict[str, Any]] = None) -> Any:
        body_bytes = None
        if payload is not None:
            body_bytes = json.dumps(payload).encode("utf-8")

        for attempt in range(2):
            headers = {"Accept": "application/json"}
            token = self._get_access_token(force_refresh=(attempt > 0))
            if token:
                headers["Authorization"] = f"Bearer {token}"
            if body_bytes is not None:
                headers["Content-Type"] = "application/json; charset=utf-8"

            req = urllib_request.Request(url, data=body_bytes, headers=headers, method=method)
            try:
                with urllib_request.urlopen(req, timeout=10.0) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw else {}
            except urllib_error.HTTPError as e:
                if e.code == 401 and attempt == 0 and not self.emulator_host:
                    self._invalidate_cached_token()
                    continue
                raise

    @staticmethod
    def _encode_fields(values: Dict[str, Any]) -> Dict[str, Any]:
        fields: Dict[str, Any] = {}
        for key, val in values.items():
            if val is None:
                fields[key] = {"nullValue": None}
            elif isinstance(val, _FirestoreTimestamp):
                fields[key] = {"timestampValue": val.iso}
            elif isinstance(val, bool):
                fields[key] = {"booleanValue": val}
            elif isinstance(val, int):
                fields[key] = {"integerValue": str(val)}
            else:
                fields[key] = {"stringValue": str(val)}
        return fields

    @staticmethod
    def _decode_fields(fields: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for key, typed in fields.items():
            if "stringValue" in typed:
                out[key] = typed["stringValue"]
            elif "integerValue" in typed:
                out[key] = int(typed["integerValue"])
            elif "booleanValue" in typed:
                out[key] = bool(typed["booleanValue"])
            elif "timestampValue" in typed:
                out[key] = typed["timestampValue"]
            elif "nullValue" in typed:
                out[key] = None
        return out

    def _get_doc(self, doc_id: str, collection: Optional[str] = None) -> Optional[Dict[str, Any]]:
        col = collection or self.collection
        safe_id = urllib_parse.quote(doc_id, safe="")
        url = f"{self._api_origin}/v1/{self._db_root}/{col}/{safe_id}"
        try:
            return self._request_json("GET", url)
        except urllib_error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def _create_doc(self, doc_id: str, fields: Dict[str, Any], collection: Optional[str] = None) -> Any:
        col = collection or self.collection
        safe_id = urllib_parse.quote(doc_id, safe="")
        url = f"{self._api_origin}/v1/{self._db_root}/{col}?documentId={safe_id}"
        return self._request_json("POST", url, {"fields": fields})

    def _commit_writes(self, writes: List[Dict[str, Any]]) -> None:
        url = f"{self._api_origin}/v1/{self._db_root}:commit"
        self._request_json("POST", url, {"writes": writes})

    def _mark_receipt_firestore(self, secret_id: str, outcome: str, finalized_at: int) -> None:
        receipt_exp = finalized_at + RECEIPT_TTL_SECONDS
        for attempt in range(3):
            doc = self._get_doc(secret_id, collection=self.receipts_collection)
            if not doc:
                return
            fields = dict(doc.get("fields", {}))
            data = self._decode_fields(fields)
            if data.get("outcome") != "active":
                return
            doc_name = doc.get("name", self._doc_name(secret_id, self.receipts_collection))
            update_time = doc.get("updateTime")
            fields["outcome"] = {"stringValue": outcome}
            fields["finalized_at"] = {"integerValue": str(finalized_at)}
            fields["receipt_expires_at"] = {"integerValue": str(receipt_exp)}
            fields["expires_at_ts"] = {"timestampValue": _FirestoreTimestamp(receipt_exp).iso}
            write: Dict[str, Any] = {
                "update": {"name": doc_name, "fields": fields},
                "updateMask": {"fieldPaths": ["outcome", "finalized_at", "receipt_expires_at", "expires_at_ts"]},
            }
            if update_time:
                write["currentDocument"] = {"updateTime": update_time}
            try:
                self._commit_writes([write])
                return
            except urllib_error.HTTPError as e:
                if e.code in (404, 409, 412) and attempt < 2:
                    time.sleep(random.uniform(0.01, 0.04))
                    continue
                return

    def _delete_chunks_firestore(self, secret_id: str, total_chunks: int) -> None:
        if total_chunks <= 0:
            return
        writes = []
        for idx in range(total_chunks):
            chunk_id = self._chunk_doc_id(secret_id, idx)
            writes.append({"delete": self._doc_name(chunk_id, self.chunks_collection)})
        for i in range(0, len(writes), 100):
            try:
                self._commit_writes(writes[i:i + 100])
            except urllib_error.HTTPError:
                pass

    def save_secret(
        self,
        secret_id: str,
        ciphertext: str,
        iv: str,
        salt: Optional[str] = None,
        max_views: int = 1,
        ttl_seconds: int = 3600,
        receipt: bool = False,
    ) -> Dict[str, Any]:
        if len(ciphertext) > self._MAX_CIPHERTEXT_CHARS:
            raise PayloadTooLargeError(
                "Encrypted payload exceeds Firestore 1 MiB document limit (try a smaller file)."
            )
        now = int(time.time())
        expires_at = now + ttl_seconds
        delete_token = py_secrets.token_urlsafe(24)
        delete_token_hash = _hash_token(delete_token)

        status_token: Optional[str] = None
        status_token_hash: Optional[str] = None
        if receipt:
            status_token = py_secrets.token_urlsafe(24)
            status_token_hash = _hash_token(status_token)

        fields = self._encode_fields({
            "id": secret_id,
            "ciphertext": ciphertext,
            "iv": iv,
            "salt": salt,
            "max_views": max_views,
            "views_count": 0,
            "expires_at": expires_at,
            "expires_at_ts": _FirestoreTimestamp(expires_at),
            "created_at": now,
            "delete_token_hash": delete_token_hash,
            "status_token_hash": status_token_hash,
            "chunked": False,
            "total_chunks": 0,
            "finalized": True,
            "ttl_seconds": ttl_seconds,
            "upload_token_hash": None,
            "chunk_tokens_json": "[]",
        })
        self._create_doc(secret_id, fields)

        if status_token_hash:
            rec_exp = expires_at + RECEIPT_TTL_SECONDS
            rec_fields = self._encode_fields({
                "id": secret_id,
                "status_token_hash": status_token_hash,
                "outcome": "active",
                "expires_at": expires_at,
                "finalized_at": None,
                "receipt_expires_at": rec_exp,
                "expires_at_ts": _FirestoreTimestamp(rec_exp),
            })
            self._create_doc(secret_id, rec_fields, collection=self.receipts_collection)

        res: Dict[str, Any] = {
            "id": secret_id,
            "expires_at": expires_at,
            "max_views": max_views,
            "delete_token": delete_token,
        }
        if status_token is not None:
            res["status_token"] = status_token
        return res

    def get_meta(self, secret_id: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        doc = self._get_doc(secret_id)
        if not doc:
            return None
        data = self._decode_fields(doc.get("fields", {}))
        expires_at = int(data.get("expires_at", 0))
        max_views = int(data.get("max_views", 1))
        views_count = int(data.get("views_count", 0))
        is_chunked = bool(data.get("chunked", False))
        is_finalized = bool(data.get("finalized", True))

        if expires_at <= now:
            if data.get("status_token_hash") and views_count < max_views:
                self._mark_receipt_firestore(secret_id, "expired", expires_at)
            update_time = doc.get("updateTime")
            if update_time:
                try:
                    self._commit_writes([{
                        "delete": doc.get("name", self._doc_name(secret_id)),
                        "currentDocument": {"updateTime": update_time},
                    }])
                except urllib_error.HTTPError:
                    pass
            if is_chunked:
                self._delete_chunks_firestore(secret_id, int(data.get("total_chunks", 0)))
            return None

        if not is_finalized:
            return None

        if views_count >= max_views:
            if not is_chunked:
                update_time = doc.get("updateTime")
                if update_time:
                    try:
                        self._commit_writes([{
                            "delete": doc.get("name", self._doc_name(secret_id)),
                            "currentDocument": {"updateTime": update_time},
                        }])
                    except urllib_error.HTTPError:
                        pass
            return None

        return {
            "id": secret_id,
            "requires_passphrase": bool(data.get("salt")),
            "views_left": max_views - views_count,
            "max_views": max_views,
            "expires_at": expires_at,
            "chunked": is_chunked,
            "total_chunks": int(data.get("total_chunks", 0)),
        }

    def consume_secret(self, secret_id: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        max_attempts = 5
        for attempt in range(max_attempts):
            doc = self._get_doc(secret_id)
            if not doc:
                return None
            doc_name = doc.get("name", self._doc_name(secret_id))
            update_time = doc.get("updateTime")
            fields = dict(doc.get("fields", {}))
            data = self._decode_fields(fields)

            max_views = int(data.get("max_views", 1))
            current_views = int(data.get("views_count", 0))
            expires_at = int(data.get("expires_at", 0))
            is_chunked = bool(data.get("chunked", False))
            is_finalized = bool(data.get("finalized", True))

            if expires_at <= now:
                if data.get("status_token_hash") and current_views < max_views:
                    self._mark_receipt_firestore(secret_id, "expired", expires_at)
                try:
                    self._commit_writes([{
                        "delete": doc_name,
                        "currentDocument": {"updateTime": update_time},
                    }])
                except urllib_error.HTTPError:
                    pass
                if is_chunked:
                    self._delete_chunks_firestore(secret_id, int(data.get("total_chunks", 0)))
                return None

            if not is_finalized:
                return None

            if current_views >= max_views:
                if not is_chunked:
                    try:
                        self._commit_writes([{
                            "delete": doc_name,
                            "currentDocument": {"updateTime": update_time},
                        }])
                    except urllib_error.HTTPError:
                        pass
                return None

            new_views = current_views + 1
            views_left = max_views - new_views
            burned = views_left <= 0

            chunk_read_token: Optional[str] = None
            if is_chunked:
                chunk_read_token = py_secrets.token_urlsafe(24)
                token_hash = _hash_token(chunk_read_token)
                token_exp = now + CHUNK_DRAIN_GRACE_SECONDS
                try:
                    tokens = json.loads(data.get("chunk_tokens_json") or "[]")
                    if not isinstance(tokens, list):
                        tokens = []
                except Exception:
                    tokens = []
                tokens = [t for t in tokens if isinstance(t, dict) and int(t.get("exp", 0)) > now]
                tokens.append({"h": token_hash, "exp": token_exp})

                fields["views_count"] = {"integerValue": str(new_views)}
                fields["chunk_tokens_json"] = {"stringValue": json.dumps(tokens)}
                update_paths = ["views_count", "chunk_tokens_json"]
                if burned:
                    fields["expires_at"] = {"integerValue": str(token_exp)}
                    fields["expires_at_ts"] = {"timestampValue": _FirestoreTimestamp(token_exp).iso}
                    update_paths.extend(["expires_at", "expires_at_ts"])
                write = {
                    "update": {"name": doc_name, "fields": fields},
                    "updateMask": {"fieldPaths": update_paths},
                    "currentDocument": {"updateTime": update_time},
                }
            elif burned:
                write = {
                    "delete": doc_name,
                    "currentDocument": {"updateTime": update_time},
                }
            else:
                fields["views_count"] = {"integerValue": str(new_views)}
                write = {
                    "update": {"name": doc_name, "fields": fields},
                    "updateMask": {"fieldPaths": ["views_count"]},
                    "currentDocument": {"updateTime": update_time},
                }

            try:
                self._commit_writes([write])
                if burned and data.get("status_token_hash"):
                    self._mark_receipt_firestore(secret_id, "consumed", now)
                out: Dict[str, Any] = {
                    "id": secret_id,
                    "ciphertext": data["ciphertext"],
                    "iv": data["iv"],
                    "salt": data.get("salt"),
                    "views_left": max(0, views_left),
                    "burned": burned,
                    "chunked": is_chunked,
                }
                if is_chunked:
                    out["total_chunks"] = int(data.get("total_chunks", 0))
                    out["chunk_read_token"] = chunk_read_token
                return out
            except urllib_error.HTTPError as e:
                if e.code == 404:
                    return None
                if e.code in (400, 409, 412):
                    if attempt < max_attempts - 1:
                        time.sleep(random.uniform(0.01, 0.05) * (attempt + 1))
                        continue
                    raise ConcurrencyConflictError("Concurrent modification conflict on secret consumption.") from e
                raise
        raise ConcurrencyConflictError("Concurrent modification conflict on secret consumption.")

    def revoke_secret(self, secret_id: str, delete_token: str) -> str:
        if not delete_token:
            return "forbidden"
        now = int(time.time())
        candidate_hash = _hash_token(delete_token)
        for attempt in range(3):
            doc = self._get_doc(secret_id)
            if not doc:
                return "not_found"
            data = self._decode_fields(doc.get("fields", {}))
            if int(data.get("views_count", 0)) >= int(data.get("max_views", 1)):
                return "not_found"
            stored_hash = data.get("delete_token_hash") or ""
            if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                return "forbidden"
            doc_name = doc.get("name", self._doc_name(secret_id))
            update_time = doc.get("updateTime")
            expires_at = int(data.get("expires_at", 0))
            try:
                self._commit_writes([{
                    "delete": doc_name,
                    "currentDocument": {"updateTime": update_time},
                }])
                if data.get("chunked"):
                    self._delete_chunks_firestore(secret_id, int(data.get("total_chunks", 0)))
                if expires_at <= now:
                    if data.get("status_token_hash"):
                        self._mark_receipt_firestore(secret_id, "expired", expires_at)
                    return "not_found"
                if data.get("status_token_hash"):
                    self._mark_receipt_firestore(secret_id, "revoked", now)
                return "ok"
            except urllib_error.HTTPError as e:
                if e.code == 404:
                    return "not_found"
                if e.code in (400, 409, 412):
                    if attempt < 2:
                        time.sleep(random.uniform(0.01, 0.04))
                        continue
                    raise ConcurrencyConflictError("Concurrent modification conflict on secret revocation.") from e
                raise
        return "not_found"

    def get_receipt(self, secret_id: str, status_token: str) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not status_token:
            return "forbidden", None
        now = int(time.time())
        candidate_hash = _hash_token(status_token)

        doc = self._get_doc(secret_id, collection=self.receipts_collection)
        if not doc:
            return "not_found", None
        data = self._decode_fields(doc.get("fields", {}))
        stored_hash = data.get("status_token_hash") or ""
        if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
            return "forbidden", None

        rec_exp = int(data.get("receipt_expires_at", 0))
        if rec_exp <= now:
            try:
                self._commit_writes([{"delete": doc.get("name", self._doc_name(secret_id, self.receipts_collection))}])
            except urllib_error.HTTPError:
                pass
            return "not_found", None

        outcome = data.get("outcome", "active")
        if outcome == "active":
            sec_doc = self._get_doc(secret_id)
            if sec_doc:
                sec = self._decode_fields(sec_doc.get("fields", {}))
                sec_exp = int(sec.get("expires_at", 0))
                max_views = int(sec.get("max_views", 1))
                views_count = int(sec.get("views_count", 0))
                if sec_exp > now and views_count < max_views:
                    return "ok", {
                        "id": secret_id,
                        "outcome": "active",
                        "views_left": max_views - views_count,
                        "expires_at": sec_exp,
                    }
                finalized_at = min(now, sec_exp)
                try:
                    self._commit_writes([{"delete": sec_doc.get("name", self._doc_name(secret_id))}])
                except urllib_error.HTTPError:
                    pass
                if sec.get("chunked"):
                    self._delete_chunks_firestore(secret_id, int(sec.get("total_chunks", 0)))
            else:
                finalized_at = min(now, int(data.get("expires_at", now)))

            new_rec_exp = finalized_at + RECEIPT_TTL_SECONDS
            if new_rec_exp <= now:
                try:
                    self._commit_writes([{"delete": doc.get("name", self._doc_name(secret_id, self.receipts_collection))}])
                except urllib_error.HTTPError:
                    pass
                return "not_found", None
            self._mark_receipt_firestore(secret_id, "expired", finalized_at)
            return "ok", {
                "id": secret_id,
                "outcome": "expired",
                "finalized_at": finalized_at,
            }

        return "ok", {
            "id": secret_id,
            "outcome": outcome,
            "finalized_at": data.get("finalized_at"),
        }

    def init_chunked_secret(
        self,
        secret_id: str,
        ciphertext: str,
        iv: str,
        total_chunks: int,
        salt: Optional[str] = None,
        max_views: int = 1,
        ttl_seconds: int = 3600,
        receipt: bool = False,
    ) -> Dict[str, Any]:
        if len(ciphertext) > self._MAX_CIPHERTEXT_CHARS:
            raise PayloadTooLargeError("Encrypted manifest exceeds Firestore 1 MiB document limit.")
        now = int(time.time())
        unfinalized_expires_at = now + UNFINALIZED_CHUNK_TTL_SECONDS
        upload_token = py_secrets.token_urlsafe(24)
        delete_token = py_secrets.token_urlsafe(24)
        upload_token_hash = _hash_token(upload_token)
        delete_token_hash = _hash_token(delete_token)

        status_token: Optional[str] = None
        status_token_hash: Optional[str] = None
        if receipt:
            status_token = py_secrets.token_urlsafe(24)
            status_token_hash = _hash_token(status_token)

        fields = self._encode_fields({
            "id": secret_id,
            "ciphertext": ciphertext,
            "iv": iv,
            "salt": salt,
            "max_views": max_views,
            "views_count": 0,
            "expires_at": unfinalized_expires_at,
            "expires_at_ts": _FirestoreTimestamp(unfinalized_expires_at),
            "created_at": now,
            "delete_token_hash": delete_token_hash,
            "status_token_hash": status_token_hash,
            "chunked": True,
            "total_chunks": total_chunks,
            "finalized": False,
            "ttl_seconds": ttl_seconds,
            "upload_token_hash": upload_token_hash,
            "chunk_tokens_json": "[]",
        })
        self._create_doc(secret_id, fields)

        if status_token_hash:
            rec_exp = unfinalized_expires_at + RECEIPT_TTL_SECONDS
            rec_fields = self._encode_fields({
                "id": secret_id,
                "status_token_hash": status_token_hash,
                "outcome": "active",
                "expires_at": unfinalized_expires_at,
                "finalized_at": None,
                "receipt_expires_at": rec_exp,
                "expires_at_ts": _FirestoreTimestamp(rec_exp),
            })
            self._create_doc(secret_id, rec_fields, collection=self.receipts_collection)

        res: Dict[str, Any] = {
            "id": secret_id,
            "upload_token": upload_token,
            "delete_token": delete_token,
            "expires_at": unfinalized_expires_at,
            "max_views": max_views,
            "total_chunks": total_chunks,
        }
        if status_token is not None:
            res["status_token"] = status_token
        return res

    def put_chunk(
        self,
        secret_id: str,
        index: int,
        ciphertext: str,
        iv: str,
        upload_token: str,
    ) -> str:
        if not upload_token:
            return "forbidden"
        if len(ciphertext) > self._MAX_CIPHERTEXT_CHARS:
            raise PayloadTooLargeError("Chunk exceeds Firestore 1 MiB document limit.")
        now = int(time.time())
        candidate_hash = _hash_token(upload_token)

        doc = self._get_doc(secret_id)
        if not doc:
            return "not_found"
        data = self._decode_fields(doc.get("fields", {}))
        if not data.get("chunked"):
            return "not_found"
        stored_hash = data.get("upload_token_hash") or ""
        if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
            return "forbidden"
        expires_at = int(data.get("expires_at", 0))
        if expires_at <= now:
            if data.get("status_token_hash"):
                self._mark_receipt_firestore(secret_id, "expired", expires_at)
            try:
                self._commit_writes([{"delete": doc.get("name", self._doc_name(secret_id))}])
            except urllib_error.HTTPError:
                pass
            self._delete_chunks_firestore(secret_id, int(data.get("total_chunks", 0)))
            return "not_found"
        if data.get("finalized"):
            return "conflict"
        total_chunks = int(data.get("total_chunks", 0))
        if index < 0 or index >= total_chunks:
            return "bad_index"

        chunk_id = self._chunk_doc_id(secret_id, index)
        chunk_exp = expires_at + int(data.get("ttl_seconds", 3600))
        chunk_fields = self._encode_fields({
            "secret_id": secret_id,
            "chunk_index": index,
            "ciphertext": ciphertext,
            "iv": iv,
            "expires_at": chunk_exp,
            "expires_at_ts": _FirestoreTimestamp(chunk_exp),
        })
        existing = self._get_doc(chunk_id, collection=self.chunks_collection)
        if existing:
            self._commit_writes([{
                "update": {
                    "name": existing.get("name", self._doc_name(chunk_id, self.chunks_collection)),
                    "fields": chunk_fields,
                },
            }])
        else:
            self._create_doc(chunk_id, chunk_fields, collection=self.chunks_collection)
        return "ok"

    def finalize_chunked_secret(
        self,
        secret_id: str,
        upload_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not upload_token:
            return "forbidden", None
        now = int(time.time())
        candidate_hash = _hash_token(upload_token)

        for attempt in range(3):
            doc = self._get_doc(secret_id)
            if not doc:
                return "not_found", None
            fields = dict(doc.get("fields", {}))
            data = self._decode_fields(fields)
            if not data.get("chunked"):
                return "not_found", None
            stored_hash = data.get("upload_token_hash") or ""
            if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                return "forbidden", None
            expires_at = int(data.get("expires_at", 0))
            if expires_at <= now:
                if data.get("status_token_hash"):
                    self._mark_receipt_firestore(secret_id, "expired", expires_at)
                try:
                    self._commit_writes([{"delete": doc.get("name", self._doc_name(secret_id))}])
                except urllib_error.HTTPError:
                    pass
                self._delete_chunks_firestore(secret_id, int(data.get("total_chunks", 0)))
                return "not_found", None
            if data.get("finalized"):
                return "conflict", None

            total_chunks = int(data.get("total_chunks", 0))
            missing = []
            for idx in range(total_chunks):
                if not self._get_doc(self._chunk_doc_id(secret_id, idx), collection=self.chunks_collection):
                    missing.append(idx)
            if missing:
                return "incomplete", {"missing": missing}

            real_expires_at = now + int(data.get("ttl_seconds", 3600))
            doc_name = doc.get("name", self._doc_name(secret_id))
            update_time = doc.get("updateTime")
            fields["finalized"] = {"booleanValue": True}
            fields["expires_at"] = {"integerValue": str(real_expires_at)}
            fields["expires_at_ts"] = {"timestampValue": _FirestoreTimestamp(real_expires_at).iso}
            fields["upload_token_hash"] = {"nullValue": None}
            try:
                self._commit_writes([{
                    "update": {"name": doc_name, "fields": fields},
                    "updateMask": {"fieldPaths": ["finalized", "expires_at", "expires_at_ts", "upload_token_hash"]},
                    "currentDocument": {"updateTime": update_time},
                }])
                if data.get("status_token_hash"):
                    rec_doc = self._get_doc(secret_id, collection=self.receipts_collection)
                    if rec_doc:
                        r_fields = dict(rec_doc.get("fields", {}))
                        rec_exp = real_expires_at + RECEIPT_TTL_SECONDS
                        r_fields["expires_at"] = {"integerValue": str(real_expires_at)}
                        r_fields["receipt_expires_at"] = {"integerValue": str(rec_exp)}
                        r_fields["expires_at_ts"] = {"timestampValue": _FirestoreTimestamp(rec_exp).iso}
                        try:
                            self._commit_writes([{
                                "update": {
                                    "name": rec_doc.get("name", self._doc_name(secret_id, self.receipts_collection)),
                                    "fields": r_fields,
                                },
                                "updateMask": {"fieldPaths": ["expires_at", "receipt_expires_at", "expires_at_ts"]},
                            }])
                        except urllib_error.HTTPError:
                            pass
                return "ok", {
                    "id": secret_id,
                    "ready": True,
                    "expires_at": real_expires_at,
                    "max_views": int(data.get("max_views", 1)),
                }
            except urllib_error.HTTPError as e:
                if e.code == 404:
                    return "not_found", None
                if e.code in (400, 409, 412) and attempt < 2:
                    time.sleep(random.uniform(0.01, 0.04))
                    continue
                raise
        raise ConcurrencyConflictError("Concurrent modification conflict finalizing chunked secret.")

    def get_chunk(
        self,
        secret_id: str,
        index: int,
        chunk_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not chunk_token:
            return "forbidden", None
        now = int(time.time())
        token_hash = _hash_token(chunk_token)

        doc = self._get_doc(secret_id)
        if not doc:
            return "not_found", None
        data = self._decode_fields(doc.get("fields", {}))
        if not data.get("chunked") or not data.get("finalized") or int(data.get("expires_at", 0)) <= now:
            return "not_found", None

        try:
            tokens = json.loads(data.get("chunk_tokens_json") or "[]")
        except Exception:
            tokens = []
        matched = any(
            isinstance(t, dict)
            and hmac.compare_digest(str(t.get("h", "")), token_hash)
            and int(t.get("exp", 0)) > now
            for t in tokens
        )
        if not matched:
            return "forbidden", None

        total_chunks = int(data.get("total_chunks", 0))
        if index < 0 or index >= total_chunks:
            return "bad_index", None

        chunk_doc = self._get_doc(self._chunk_doc_id(secret_id, index), collection=self.chunks_collection)
        if not chunk_doc:
            return "not_found", None
        c_data = self._decode_fields(chunk_doc.get("fields", {}))
        return "ok", {
            "index": index,
            "ciphertext": c_data["ciphertext"],
            "iv": c_data["iv"],
        }

    def complete_chunks(self, secret_id: str, chunk_token: str) -> str:
        if not chunk_token:
            return "forbidden"
        now = int(time.time())
        token_hash = _hash_token(chunk_token)

        for attempt in range(5):
            doc = self._get_doc(secret_id)
            if not doc:
                return "not_found"
            doc_name = doc.get("name", self._doc_name(secret_id))
            update_time = doc.get("updateTime")
            fields = dict(doc.get("fields", {}))
            data = self._decode_fields(fields)

            try:
                tokens = json.loads(data.get("chunk_tokens_json") or "[]")
                if not isinstance(tokens, list):
                    tokens = []
            except Exception:
                tokens = []

            found = any(isinstance(t, dict) and hmac.compare_digest(str(t.get("h", "")), token_hash) for t in tokens)
            if not found:
                return "forbidden"

            remaining = [
                t
                for t in tokens
                if isinstance(t, dict)
                and not hmac.compare_digest(str(t.get("h", "")), token_hash)
                and int(t.get("exp", 0)) > now
            ]

            exhausted = int(data.get("views_count", 0)) >= int(data.get("max_views", 1))
            should_purge = exhausted and len(remaining) == 0

            if should_purge:
                write: Dict[str, Any] = {
                    "delete": doc_name,
                    "currentDocument": {"updateTime": update_time},
                }
            else:
                fields["chunk_tokens_json"] = {"stringValue": json.dumps(remaining)}
                write = {
                    "update": {"name": doc_name, "fields": fields},
                    "updateMask": {"fieldPaths": ["chunk_tokens_json"]},
                    "currentDocument": {"updateTime": update_time},
                }

            try:
                self._commit_writes([write])
                if should_purge:
                    self._delete_chunks_firestore(secret_id, int(data.get("total_chunks", 0)))
                return "ok"
            except urllib_error.HTTPError as e:
                if e.code == 404:
                    return "not_found"
                if e.code in (400, 409, 412) and attempt < 4:
                    time.sleep(random.uniform(0.01, 0.04) * (attempt + 1))
                    continue
                raise
        raise ConcurrencyConflictError("Concurrent modification conflict completing chunked secret.")

    def create_drop(
        self,
        drop_id: str,
        pub_fingerprint: str,
        ttl_seconds: int = 3600,
    ) -> Dict[str, Any]:
        now = int(time.time())
        expires_at = now + ttl_seconds
        write_token = py_secrets.token_urlsafe(24)
        read_token = py_secrets.token_urlsafe(24)
        write_token_hash = _hash_token(write_token)
        read_token_hash = _hash_token(read_token)

        fields = self._encode_fields({
            "id": drop_id,
            "pub_fingerprint": pub_fingerprint,
            "status": "open",
            "write_token_hash": write_token_hash,
            "read_token_hash": read_token_hash,
            "ciphertext": None,
            "iv": None,
            "ephemeral_pub": None,
            "expires_at": expires_at,
            "expires_at_ts": _FirestoreTimestamp(expires_at),
            "created_at": now,
        })
        self._create_doc(drop_id, fields, collection=self.drops_collection)
        return {
            "id": drop_id,
            "write_token": write_token,
            "read_token": read_token,
            "expires_at": expires_at,
        }

    def get_drop_meta(self, drop_id: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        doc = self._get_doc(drop_id, collection=self.drops_collection)
        if not doc:
            return None
        data = self._decode_fields(doc.get("fields", {}))
        expires_at = int(data.get("expires_at", 0))
        if expires_at <= now:
            update_time = doc.get("updateTime")
            if update_time:
                try:
                    self._commit_writes([{
                        "delete": doc.get("name", self._doc_name(drop_id, self.drops_collection)),
                        "currentDocument": {"updateTime": update_time},
                    }])
                except urllib_error.HTTPError:
                    pass
            return None
        return {
            "id": drop_id,
            "status": data.get("status", "open"),
            "pub_fingerprint": data.get("pub_fingerprint", ""),
            "expires_at": expires_at,
        }

    def submit_drop(
        self,
        drop_id: str,
        write_token: str,
        ciphertext: str,
        iv: str,
        ephemeral_pub: str,
    ) -> str:
        if not write_token:
            return "forbidden"
        if len(ciphertext) > self._MAX_CIPHERTEXT_CHARS:
            raise PayloadTooLargeError(
                "Encrypted drop payload exceeds Firestore 1 MiB document limit."
            )
        now = int(time.time())
        candidate_hash = _hash_token(write_token)

        for attempt in range(3):
            doc = self._get_doc(drop_id, collection=self.drops_collection)
            if not doc:
                return "not_found"
            doc_name = doc.get("name", self._doc_name(drop_id, self.drops_collection))
            update_time = doc.get("updateTime")
            fields = dict(doc.get("fields", {}))
            data = self._decode_fields(fields)

            if int(data.get("expires_at", 0)) <= now:
                try:
                    self._commit_writes([{"delete": doc_name, "currentDocument": {"updateTime": update_time}}])
                except urllib_error.HTTPError:
                    pass
                return "not_found"

            stored_hash = data.get("write_token_hash") or ""
            if data.get("status") != "open":
                if stored_hash and not hmac.compare_digest(stored_hash, candidate_hash):
                    return "forbidden"
                return "conflict"
            if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                return "forbidden"

            fields["status"] = {"stringValue": "filled"}
            fields["ciphertext"] = {"stringValue": ciphertext}
            fields["iv"] = {"stringValue": iv}
            fields["ephemeral_pub"] = {"stringValue": ephemeral_pub}
            fields["write_token_hash"] = {"nullValue": None}
            try:
                self._commit_writes([{
                    "update": {"name": doc_name, "fields": fields},
                    "updateMask": {"fieldPaths": ["status", "ciphertext", "iv", "ephemeral_pub", "write_token_hash"]},
                    "currentDocument": {"updateTime": update_time},
                }])
                return "ok"
            except urllib_error.HTTPError as e:
                if e.code == 404:
                    return "not_found"
                if e.code in (400, 409, 412) and attempt < 2:
                    time.sleep(random.uniform(0.01, 0.04))
                    continue
                raise
        raise ConcurrencyConflictError("Concurrent modification conflict submitting drop.")

    def consume_drop(
        self,
        drop_id: str,
        read_token: str,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        if not read_token:
            return "forbidden", None
        now = int(time.time())
        candidate_hash = _hash_token(read_token)

        for attempt in range(3):
            doc = self._get_doc(drop_id, collection=self.drops_collection)
            if not doc:
                return "not_found", None
            doc_name = doc.get("name", self._doc_name(drop_id, self.drops_collection))
            update_time = doc.get("updateTime")
            data = self._decode_fields(doc.get("fields", {}))

            if int(data.get("expires_at", 0)) <= now:
                try:
                    self._commit_writes([{"delete": doc_name, "currentDocument": {"updateTime": update_time}}])
                except urllib_error.HTTPError:
                    pass
                return "not_found", None

            stored_hash = data.get("read_token_hash") or ""
            if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                return "forbidden", None
            if data.get("status") != "filled":
                return "conflict", None

            try:
                self._commit_writes([{
                    "delete": doc_name,
                    "currentDocument": {"updateTime": update_time},
                }])
                return "ok", {
                    "id": drop_id,
                    "ciphertext": data["ciphertext"],
                    "iv": data["iv"],
                    "ephemeral_pub": data["ephemeral_pub"],
                    "burned": True,
                }
            except urllib_error.HTTPError as e:
                if e.code == 404:
                    return "not_found", None
                if e.code in (400, 409, 412) and attempt < 2:
                    time.sleep(random.uniform(0.01, 0.04))
                    continue
                raise
        raise ConcurrencyConflictError("Concurrent modification conflict consuming drop.")

    def revoke_drop(self, drop_id: str, read_token: str) -> str:
        if not read_token:
            return "forbidden"
        now = int(time.time())
        candidate_hash = _hash_token(read_token)

        for attempt in range(3):
            doc = self._get_doc(drop_id, collection=self.drops_collection)
            if not doc:
                return "not_found"
            doc_name = doc.get("name", self._doc_name(drop_id, self.drops_collection))
            update_time = doc.get("updateTime")
            data = self._decode_fields(doc.get("fields", {}))
            stored_hash = data.get("read_token_hash") or ""
            if not stored_hash or not hmac.compare_digest(stored_hash, candidate_hash):
                return "forbidden"

            try:
                self._commit_writes([{
                    "delete": doc_name,
                    "currentDocument": {"updateTime": update_time},
                }])
                if int(data.get("expires_at", 0)) <= now:
                    return "not_found"
                return "ok"
            except urllib_error.HTTPError as e:
                if e.code == 404:
                    return "not_found"
                if e.code in (400, 409, 412) and attempt < 2:
                    time.sleep(random.uniform(0.01, 0.04))
                    continue
                raise
        return "not_found"

    def _purge_collection(self, collection: str, field_path: str, now: int) -> int:
        url = f"{self._api_origin}/v1/{self._db_root}:runQuery"
        query = {
            "structuredQuery": {
                "from": [{"collectionId": collection}],
                "where": {
                    "fieldFilter": {
                        "field": {"fieldPath": field_path},
                        "op": "LESS_THAN_OR_EQUAL",
                        "value": {"integerValue": str(now)},
                    }
                },
                "limit": 100,
            }
        }
        purged = 0
        for _ in range(10):
            try:
                rows = self._request_json("POST", url, query)
            except Exception:
                break
            if not isinstance(rows, list):
                break
            writes = []
            for row in rows:
                if not (isinstance(row, dict) and isinstance(row.get("document"), dict) and "name" in row["document"]):
                    continue
                doc = row["document"]
                if collection == self.secrets_collection_name():
                    data = self._decode_fields(doc.get("fields", {}))
                    sec_id = data.get("id")
                    if sec_id and data.get("status_token_hash") and int(data.get("views_count", 0)) < int(data.get("max_views", 1)):
                        self._mark_receipt_firestore(str(sec_id), "expired", int(data.get("expires_at", now)))
                    if sec_id and data.get("chunked"):
                        self._delete_chunks_firestore(str(sec_id), int(data.get("total_chunks", 0)))
                writes.append({"delete": doc["name"]})
            if not writes:
                break
            try:
                self._commit_writes(writes)
                purged += len(writes)
            except Exception:
                break
            if len(writes) < 100:
                break
        return purged

    def secrets_collection_name(self) -> str:
        return self.collection

    def purge_expired(self) -> int:
        now = int(time.time())
        total_purged = 0
        total_purged += self._purge_collection(self.collection, "expires_at", now)
        total_purged += self._purge_collection(self.chunks_collection, "expires_at", now)
        total_purged += self._purge_collection(self.receipts_collection, "receipt_expires_at", now)
        total_purged += self._purge_collection(self.drops_collection, "expires_at", now)
        return total_purged


def create_secret_store(db_path: str = "secrets.db") -> SecretStore:
    """Selects SQLite (default) or durable Firestore REST backend via STORAGE_BACKEND."""
    backend = os.environ.get("STORAGE_BACKEND", "sqlite").strip().lower()
    if backend == "firestore":
        return FirestoreSecretDB(
            collection=os.environ.get("FIRESTORE_COLLECTION", "burnbin_secrets"),
            database=os.environ.get("FIRESTORE_DATABASE", "(default)"),
        )
    return SecretDB(db_path=db_path)
