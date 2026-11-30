"""Tests for CryptoManager."""

from pathlib import Path

from terminal_mcp.crypto import CryptoManager


def test_encrypt_decrypt_roundtrip(tmp_path: Path) -> None:
    cm = CryptoManager(data_dir=tmp_path)
    secret = "s3cr3t-passw0rd-中文!"
    token = cm.encrypt(secret)
    assert token != secret
    assert cm.decrypt(token) == secret


def test_empty_string_handling(tmp_path: Path) -> None:
    cm = CryptoManager(data_dir=tmp_path)
    assert cm.encrypt("") == ""
    assert cm.decrypt("") == ""


def test_key_persistence(tmp_path: Path) -> None:
    cm1 = CryptoManager(data_dir=tmp_path)
    token = cm1.encrypt("persisted-secret")
    cm2 = CryptoManager(data_dir=tmp_path)
    assert cm2.decrypt(token) == "persisted-secret"
