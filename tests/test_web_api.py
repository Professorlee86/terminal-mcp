"""Tests for FastAPI Web UI and REST endpoints."""

from pathlib import Path

from fastapi.testclient import TestClient

from terminal_mcp.web_server import create_app


def test_web_api_crud_and_local_exec(tmp_path: Path) -> None:
    app = create_app(data_dir=tmp_path)
    client = TestClient(app)

    # Index HTML
    res = client.get("/")
    assert res.status_code == 200
    assert "Terminal MCP" in res.text

    # Create local terminal
    res = client.post(
        "/api/terminals",
        json={
            "name": "local-dev",
            "protocol": "local",
            "remark": "本机测试终端",
            "tags": "local,dev",
        },
    )
    assert res.status_code == 201
    term_id = res.json()["item"]["id"]

    # Duplicate name returns 409
    dup = client.post("/api/terminals", json={"name": "local-dev", "protocol": "local"})
    assert dup.status_code == 409

    # List & search
    listed = client.get("/api/terminals?q=local-dev").json()["items"]
    assert len(listed) == 1

    # Test connection
    test_res = client.post(f"/api/terminals/{term_id}/test")
    assert test_res.status_code == 200
    assert test_res.json()["ok"] is True
    assert test_res.json()["status"] == "online"

    # Quick exec
    exec_res = client.post(
        f"/api/terminals/{term_id}/exec",
        json={"command": "echo hello-terminal-mcp"},
    )
    assert exec_res.status_code == 200
    assert exec_res.json()["ok"] is True
    assert "hello-terminal-mcp" in exec_res.json()["stdout"]

    # MCP config endpoint
    cfg_res = client.get("/api/mcp-config")
    assert cfg_res.status_code == 200
    assert "terminal-mcp" in cfg_res.json()["config"]["mcpServers"]

    # Audit logs
    logs = client.get("/api/logs").json()["items"]
    assert len(logs) >= 2

    # Delete
    del_res = client.delete(f"/api/terminals/{term_id}")
    assert del_res.status_code == 200


def test_batch_import_api(tmp_path: Path) -> None:
    app = create_app(data_dir=tmp_path)
    client = TestClient(app)

    batch1 = client.post(
        "/api/terminals/batch",
        json={
            "on_duplicate": "skip",
            "items": [
                {"name": "op-1", "protocol": "ssh", "host": "10.2.1.10", "username": "root", "auth_type": "key", "tags": "openwrt"},
                {"name": "op-2", "protocol": "ssh", "host": "10.2.1.11", "username": "root", "auth_type": "password", "password": "pw", "tags": "openwrt"},
            ],
        },
    )
    assert batch1.status_code == 200
    assert batch1.json()["created"] == 2
    assert batch1.json()["skipped"] == 0

    # Duplicate skip
    batch2 = client.post(
        "/api/terminals/batch",
        json={
            "on_duplicate": "skip",
            "items": [{"name": "op-1", "protocol": "ssh", "host": "10.2.1.99"}],
        },
    )
    assert batch2.json()["skipped"] == 1

    # Duplicate update
    batch3 = client.post(
        "/api/terminals/batch",
        json={
            "on_duplicate": "update",
            "items": [{"name": "op-1", "protocol": "ssh", "host": "10.2.1.99", "remark": "updated"}],
        },
    )
    assert batch3.json()["updated"] == 1
    listed = client.get("/api/terminals?q=op-1").json()["items"]
    assert listed[0]["host"] == "10.2.1.99"
    assert listed[0]["remark"] == "updated"
