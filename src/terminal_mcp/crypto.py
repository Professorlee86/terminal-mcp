"""Symmetric encryption utilities for terminal credentials."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet


def get_data_dir() -> Path:
    """Return the data directory path, creating it if necessary."""
    env_dir = os.environ.get("TERMINAL_MCP_DATA_DIR", "").strip()
    data_dir = Path(env_dir).expanduser() if env_dir else Path.home() / ".terminal-mcp"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


class CryptoManager:
    """Manages Fernet key generation, loading, and credential encryption."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir if data_dir is not None else get_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.key_path = self.data_dir / "secret.key"
        self._fernet = Fernet(self._load_or_create_key())

    def _load_or_create_key(self) -> bytes:
        if self.key_path.exists():
            return self.key_path.read_bytes().strip()
        key = Fernet.generate_key()
        self.key_path.write_bytes(key)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a plaintext string; empty string returns empty string."""
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, token: str) -> str:
        """Decrypt a ciphertext token; empty string returns empty string."""
        if not token:
            return ""
        return self._fernet.decrypt(token.encode("utf-8")).decode("utf-8")
