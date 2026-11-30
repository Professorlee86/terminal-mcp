"""Tests for MCP tool functions."""

from pathlib import Path

from terminal_mcp import mcp_server
from terminal_mcp.db import Database


def test_mcp_tools_with_local_terminal(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TERMINAL_MCP_DATA_DIR", str(tmp_path))

    db = Database()
    db.create_terminal(
        {
            "name": "my-mac",
            "protocol": "local",
            "remark": "Local machine",
            "tags": "local",
        }
    )

    items = mcp_server.list_terminals()
    assert len(items) == 1
    assert items[0]["name"] == "my-mac"

    conn_res = mcp_server.test_connection("my-mac")
    assert conn_res["ok"] is True

    cmd_res = mcp_server.run_command("my-mac", "echo mcp-works")
    assert cmd_res["ok"] is True
    assert "mcp-works" in cmd_res["stdout"]
