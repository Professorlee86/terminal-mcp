"""Tests for Database CRUD, secret masking, and audit logs."""

from pathlib import Path

import pytest

from terminal_mcp.db import Database, DuplicateTerminalError


def test_terminal_crud_and_secret_masking(tmp_path: Path) -> None:
    db = Database(data_dir=tmp_path)
    created = db.create_terminal(
        {
            "name": "prod-1",
            "protocol": "ssh",
            "host": "10.0.0.10",
            "port": 2222,
            "username": "ops",
            "auth_type": "password",
            "password": "top-secret-password",
            "remark": "生产主节点",
            "tags": "prod,web",
        }
    )

    assert created["name"] == "prod-1"
    assert created["has_password"] is True
    assert "password" not in created
    assert "password_enc" not in created

    with_secrets = db.get_terminal_with_secrets("prod-1")
    assert with_secrets is not None
    assert with_secrets["password"] == "top-secret-password"

    # Partial update without password preserves old password
    updated = db.update_terminal(
        created["id"],
        {"name": "prod-1", "remark": "更新后的备注", "password": ""},
    )
    assert updated is not None
    assert updated["remark"] == "更新后的备注"
    assert updated["has_password"] is True
    assert db.get_terminal_with_secrets(created["id"])["password"] == "top-secret-password"

    assert db.delete_terminal(created["id"]) is True
    assert db.get_terminal_public(created["id"]) is None


def test_duplicate_name_raises(tmp_path: Path) -> None:
    db = Database(data_dir=tmp_path)
    db.create_terminal({"name": "dup", "protocol": "local"})
    with pytest.raises(DuplicateTerminalError):
        db.create_terminal({"name": "dup", "protocol": "local"})


def test_audit_logs(tmp_path: Path) -> None:
    db = Database(data_dir=tmp_path)
    db.add_audit_log(1, "node-a", "mcp", "run_command", "uptime", 0, 12)
    logs = db.list_audit_logs(limit=10)
    assert len(logs) == 1
    assert logs[0]["terminal_name"] == "node-a"
    assert logs[0]["command"] == "uptime"


def test_key_auth_type_public_masking(tmp_path: Path) -> None:
    db = Database(data_dir=tmp_path)
    pem_term = db.create_terminal(
        {
            "name": "pem-node",
            "protocol": "ssh",
            "host": "10.0.0.1",
            "auth_type": "key",
            "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
        }
    )
    assert pem_term["has_private_key"] is True
    assert pem_term["key_file_path"] == ""

    path_term = db.create_terminal(
        {
            "name": "path-node",
            "protocol": "ssh",
            "host": "10.0.0.2",
            "auth_type": "key",
            "private_key": "~/.ssh/id_ed25519",
        }
    )
    assert path_term["has_private_key"] is True
    assert path_term["key_file_path"] == "~/.ssh/id_ed25519"
