"""SQLite storage for terminal configurations and audit logs."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from terminal_mcp.crypto import CryptoManager, get_data_dir


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class DuplicateTerminalError(ValueError):
    """Raised when creating or renaming a terminal to an existing name."""


class Database:
    """SQLite database wrapper for terminals and audit logs."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir if data_dir is not None else get_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "terminals.db"
        self.crypto = CryptoManager(self.data_dir)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS terminals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    protocol TEXT NOT NULL DEFAULT 'ssh',
                    host TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 22,
                    username TEXT NOT NULL DEFAULT '',
                    auth_type TEXT NOT NULL DEFAULT 'password',
                    password_enc TEXT NOT NULL DEFAULT '',
                    private_key_enc TEXT NOT NULL DEFAULT '',
                    passphrase_enc TEXT NOT NULL DEFAULT '',
                    remark TEXT NOT NULL DEFAULT '',
                    tags TEXT NOT NULL DEFAULT '',
                    last_status TEXT NOT NULL DEFAULT 'unknown',
                    last_checked_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    terminal_id INTEGER,
                    terminal_name TEXT NOT NULL,
                    source TEXT NOT NULL,
                    action TEXT NOT NULL,
                    command TEXT NOT NULL DEFAULT '',
                    exit_code INTEGER,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )

    def _to_public_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        auth_type = row["auth_type"]
        key_file_path = ""
        if auth_type in ("key_file", "key") and row["private_key_enc"]:
            decrypted = self.crypto.decrypt(row["private_key_enc"])
            if not decrypted.strip().startswith("-----BEGIN"):
                key_file_path = decrypted

        return {
            "id": row["id"],
            "name": row["name"],
            "protocol": row["protocol"],
            "host": row["host"],
            "port": row["port"],
            "username": row["username"],
            "auth_type": auth_type,
            "has_password": bool(row["password_enc"]),
            "has_private_key": bool(row["private_key_enc"]),
            "has_passphrase": bool(row["passphrase_enc"]),
            "key_file_path": key_file_path,
            "remark": row["remark"],
            "tags": row["tags"],
            "last_status": row["last_status"],
            "last_checked_at": row["last_checked_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _to_secret_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        data = self._to_public_dict(row)
        data["password"] = self.crypto.decrypt(row["password_enc"])
        data["private_key"] = self.crypto.decrypt(row["private_key_enc"])
        data["passphrase"] = self.crypto.decrypt(row["passphrase_enc"])
        return data

    def _lookup_row(self, conn: sqlite3.Connection, identifier: int | str) -> sqlite3.Row | None:
        if isinstance(identifier, int) or (isinstance(identifier, str) and identifier.isdigit()):
            row = conn.execute(
                "SELECT * FROM terminals WHERE id = ?", (int(identifier),)
            ).fetchone()
            if row is not None:
                return row
        return conn.execute(
            "SELECT * FROM terminals WHERE name = ?", (str(identifier),)
        ).fetchone()

    def list_terminals(self, query: str = "", tag: str = "") -> list[dict[str, Any]]:
        """List terminals in public format with optional text search and tag filter."""
        sql = "SELECT * FROM terminals WHERE 1=1"
        params: list[Any] = []
        if query:
            like = f"%{query.strip()}%"
            sql += " AND (name LIKE ? OR host LIKE ? OR username LIKE ? OR remark LIKE ? OR tags LIKE ?)"
            params.extend([like, like, like, like, like])
        if tag:
            sql += " AND tags LIKE ?"
            params.append(f"%{tag.strip()}%")
        sql += " ORDER BY id DESC"

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._to_public_dict(r) for r in rows]

    def get_terminal_public(self, identifier: int | str) -> dict[str, Any] | None:
        """Fetch a single terminal without decrypted passwords or private key text."""
        with self._connect() as conn:
            row = self._lookup_row(conn, identifier)
        return self._to_public_dict(row) if row is not None else None

    def get_terminal_with_secrets(self, identifier: int | str) -> dict[str, Any] | None:
        """Fetch a single terminal with decrypted credentials for internal execution."""
        with self._connect() as conn:
            row = self._lookup_row(conn, identifier)
        return self._to_secret_dict(row) if row is not None else None

    def create_terminal(self, data: dict[str, Any]) -> dict[str, Any]:
        """Create a new terminal entry."""
        now = _utc_now()
        name = str(data.get("name", "")).strip()
        if not name:
            raise ValueError("Terminal name is required")

        protocol = str(data.get("protocol", "ssh")).strip().lower() or "ssh"
        host = str(data.get("host", "")).strip()
        port = int(data.get("port") or (22 if protocol == "ssh" else 0))
        username = str(data.get("username", "")).strip()
        auth_type = str(data.get("auth_type", "password")).strip().lower() or "password"

        password_enc = self.crypto.encrypt(str(data.get("password") or ""))
        private_key_enc = self.crypto.encrypt(str(data.get("private_key") or ""))
        passphrase_enc = self.crypto.encrypt(str(data.get("passphrase") or ""))
        remark = str(data.get("remark", "")).strip()
        tags = str(data.get("tags", "")).strip()

        try:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO terminals (
                        name, protocol, host, port, username, auth_type,
                        password_enc, private_key_enc, passphrase_enc,
                        remark, tags, last_status, last_checked_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unknown', '', ?, ?)
                    """,
                    (
                        name, protocol, host, port, username, auth_type,
                        password_enc, private_key_enc, passphrase_enc,
                        remark, tags, now, now,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM terminals WHERE id = ?", (cur.lastrowid,)
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise DuplicateTerminalError(f"Terminal '{name}' already exists") from exc

        return self._to_public_dict(row)

    def update_terminal(self, terminal_id: int, data: dict[str, Any]) -> dict[str, Any] | None:
        """Update an existing terminal; empty secret fields preserve existing values unless cleared."""
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM terminals WHERE id = ?", (terminal_id,)
            ).fetchone()
            if existing is None:
                return None

            name = str(data.get("name", existing["name"])).strip()
            if not name:
                raise ValueError("Terminal name cannot be empty")
            protocol = str(data.get("protocol", existing["protocol"])).strip().lower()
            host = str(data.get("host", existing["host"])).strip()
            port = int(data["port"]) if data.get("port") is not None else existing["port"]
            username = str(data.get("username", existing["username"])).strip()
            auth_type = str(data.get("auth_type", existing["auth_type"])).strip().lower()
            remark = str(data.get("remark", existing["remark"])).strip()
            tags = str(data.get("tags", existing["tags"])).strip()

            password_enc = existing["password_enc"]
            if data.get("clear_password"):
                password_enc = ""
            elif data.get("password"):
                password_enc = self.crypto.encrypt(str(data["password"]))

            private_key_enc = existing["private_key_enc"]
            if data.get("clear_private_key"):
                private_key_enc = ""
            elif data.get("private_key"):
                private_key_enc = self.crypto.encrypt(str(data["private_key"]))

            passphrase_enc = existing["passphrase_enc"]
            if data.get("clear_passphrase"):
                passphrase_enc = ""
            elif data.get("passphrase"):
                passphrase_enc = self.crypto.encrypt(str(data["passphrase"]))

            now = _utc_now()
            try:
                conn.execute(
                    """
                    UPDATE terminals SET
                        name = ?, protocol = ?, host = ?, port = ?, username = ?,
                        auth_type = ?, password_enc = ?, private_key_enc = ?,
                        passphrase_enc = ?, remark = ?, tags = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        name, protocol, host, port, username,
                        auth_type, password_enc, private_key_enc,
                        passphrase_enc, remark, tags, now, terminal_id,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DuplicateTerminalError(f"Terminal '{name}' already exists") from exc

            row = conn.execute(
                "SELECT * FROM terminals WHERE id = ?", (terminal_id,)
            ).fetchone()
        return self._to_public_dict(row)

    def delete_terminal(self, terminal_id: int) -> bool:
        """Delete a terminal by ID."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM terminals WHERE id = ?", (terminal_id,))
        return cur.rowcount > 0

    def update_status(self, terminal_id: int, status: str) -> None:
        """Update last_status and last_checked_at for a terminal."""
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE terminals SET last_status = ?, last_checked_at = ? WHERE id = ?",
                (status, now, terminal_id),
            )

    def add_audit_log(
        self,
        terminal_id: int | None,
        terminal_name: str,
        source: str,
        action: str,
        command: str = "",
        exit_code: int | None = None,
        duration_ms: int = 0,
    ) -> None:
        """Append an audit log record."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    terminal_id, terminal_name, source, action, command,
                    exit_code, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    terminal_id,
                    terminal_name,
                    source,
                    action,
                    command[:1000],
                    exit_code,
                    duration_ms,
                    _utc_now(),
                ),
            )

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent audit logs newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
