"""MCP server exposing configured terminals to AI clients via stdio."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from terminal_mcp.db import Database
from terminal_mcp.ssh_client import (
    execute_command,
    sftp_download,
    sftp_upload,
    test_terminal_connection,
)

mcp = FastMCP("terminal-mcp")


def _get_db() -> Database:
    return Database()


@mcp.tool()
def list_terminals(tag: str = "") -> list[dict[str, Any]]:
    """List configured terminals (no secrets exposed). Optionally filter by tag."""
    return _get_db().list_terminals(tag=tag)


@mcp.tool()
def test_connection(terminal: str) -> dict[str, Any]:
    """Test connectivity to a terminal by name or ID and update its status."""
    db = _get_db()
    term = db.get_terminal_with_secrets(terminal)
    if term is None:
        return {"ok": False, "error": f"Terminal '{terminal}' not found"}

    result = test_terminal_connection(term)
    db.update_status(term["id"], "online" if result.get("ok") else "offline")
    db.add_audit_log(
        terminal_id=term["id"],
        terminal_name=term["name"],
        source="mcp",
        action="test_connection",
        exit_code=0 if result.get("ok") else 1,
        duration_ms=result.get("latency_ms", 0),
    )
    return result


@mcp.tool()
def run_command(
    terminal: str,
    command: str,
    cwd: str = "",
    timeout: int = 30,
) -> dict[str, Any]:
    """Execute a shell command on a configured terminal (by name or ID)."""
    db = _get_db()
    term = db.get_terminal_with_secrets(terminal)
    if term is None:
        return {"ok": False, "exit_code": -1, "stdout": "", "stderr": f"Terminal '{terminal}' not found"}

    result = execute_command(term, command=command, cwd=cwd, timeout=timeout)
    db.update_status(term["id"], "online" if result.get("exit_code", -1) != -1 else "offline")
    db.add_audit_log(
        terminal_id=term["id"],
        terminal_name=term["name"],
        source="mcp",
        action="run_command",
        command=command,
        exit_code=result.get("exit_code"),
        duration_ms=result.get("duration_ms", 0),
    )
    return result


@mcp.tool()
def upload_file(terminal: str, local_path: str, remote_path: str) -> dict[str, Any]:
    """Upload a local file to a remote SSH terminal via SFTP."""
    db = _get_db()
    term = db.get_terminal_with_secrets(terminal)
    if term is None:
        return {"ok": False, "error": f"Terminal '{terminal}' not found"}

    result = sftp_upload(term, local_path=local_path, remote_path=remote_path)
    db.add_audit_log(
        terminal_id=term["id"],
        terminal_name=term["name"],
        source="mcp",
        action="upload_file",
        command=f"{local_path} -> {remote_path}",
        exit_code=0 if result.get("ok") else 1,
    )
    return result


@mcp.tool()
def download_file(terminal: str, remote_path: str, local_path: str) -> dict[str, Any]:
    """Download a file from a remote SSH terminal via SFTP."""
    db = _get_db()
    term = db.get_terminal_with_secrets(terminal)
    if term is None:
        return {"ok": False, "error": f"Terminal '{terminal}' not found"}

    result = sftp_download(term, remote_path=remote_path, local_path=local_path)
    db.add_audit_log(
        terminal_id=term["id"],
        terminal_name=term["name"],
        source="mcp",
        action="download_file",
        command=f"{remote_path} -> {local_path}",
        exit_code=0 if result.get("ok") else 1,
    )
    return result


def main() -> None:
    """Entry point for stdio MCP server."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
