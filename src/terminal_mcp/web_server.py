"""FastAPI Web UI and REST/WebSocket backend for terminal-mcp."""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from terminal_mcp.db import Database, DuplicateTerminalError
from terminal_mcp.ssh_client import (
    create_ssh_client,
    execute_command,
    test_terminal_connection,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


class TerminalPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    protocol: str = Field(default="ssh")
    host: str = Field(default="")
    port: int = Field(default=22, ge=0, le=65535)
    username: str = Field(default="")
    auth_type: str = Field(default="password")
    password: str = Field(default="")
    private_key: str = Field(default="")
    passphrase: str = Field(default="")
    clear_password: bool = Field(default=False)
    clear_private_key: bool = Field(default=False)
    clear_passphrase: bool = Field(default=False)
    remark: str = Field(default="")
    tags: str = Field(default="")


class ExecPayload(BaseModel):
    command: str = Field(..., min_length=1)
    cwd: str = Field(default="")
    timeout: int = Field(default=30, ge=1, le=300)


class BatchImportPayload(BaseModel):
    items: list[TerminalPayload] = Field(default_factory=list)
    on_duplicate: str = Field(default="skip")  # "skip" | "update"


def create_app(data_dir: Path | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(title="Terminal MCP Web UI", version="0.1.0")
    db = Database(data_dir=data_dir)

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/terminals")
    def list_terminals(q: str = "", tag: str = "") -> dict[str, Any]:
        return {"items": db.list_terminals(query=q, tag=tag)}

    @app.post("/api/terminals", status_code=201)
    def create_terminal(payload: TerminalPayload) -> dict[str, Any]:
        try:
            item = db.create_terminal(payload.model_dump())
        except DuplicateTerminalError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        db.add_audit_log(item["id"], item["name"], "web", "create_terminal")
        return {"item": item}

    @app.post("/api/terminals/batch")
    def batch_import_terminals(payload: BatchImportPayload) -> dict[str, Any]:
        created = 0
        updated = 0
        skipped = 0
        errors: list[str] = []
        mode = payload.on_duplicate if payload.on_duplicate in ("skip", "update") else "skip"

        for idx, item in enumerate(payload.items, start=1):
            data = item.model_dump()
            try:
                db.create_terminal(data)
                created += 1
            except DuplicateTerminalError:
                if mode == "update":
                    existing = db.get_terminal_public(data["name"])
                    if existing is not None:
                        db.update_terminal(existing["id"], data)
                        updated += 1
                    else:
                        skipped += 1
                else:
                    skipped += 1
            except Exception as exc:
                errors.append(f"第 {idx} 条 ({data.get('name', '?')}): {exc}")

        db.add_audit_log(
            None,
            "batch",
            "web",
            "batch_import",
            command=f"created={created}, updated={updated}, skipped={skipped}, errors={len(errors)}",
            exit_code=0 if not errors else 1,
        )
        return {
            "created": created,
            "updated": updated,
            "skipped": skipped,
            "errors": errors,
        }

    @app.put("/api/terminals/{terminal_id}")
    def update_terminal(terminal_id: int, payload: TerminalPayload) -> dict[str, Any]:
        try:
            item = db.update_terminal(terminal_id, payload.model_dump())
        except DuplicateTerminalError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if item is None:
            raise HTTPException(status_code=404, detail="Terminal not found")
        db.add_audit_log(item["id"], item["name"], "web", "update_terminal")
        return {"item": item}

    @app.delete("/api/terminals/{terminal_id}")
    def delete_terminal(terminal_id: int) -> dict[str, Any]:
        existing = db.get_terminal_public(terminal_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Terminal not found")
        db.delete_terminal(terminal_id)
        db.add_audit_log(terminal_id, existing["name"], "web", "delete_terminal")
        return {"ok": True}

    @app.post("/api/terminals/{terminal_id}/test")
    def test_terminal(terminal_id: int) -> dict[str, Any]:
        term = db.get_terminal_with_secrets(terminal_id)
        if term is None:
            raise HTTPException(status_code=404, detail="Terminal not found")
        result = test_terminal_connection(term)
        status = "online" if result.get("ok") else "offline"
        db.update_status(term["id"], status)
        db.add_audit_log(
            term["id"],
            term["name"],
            "web",
            "test_connection",
            exit_code=0 if result.get("ok") else 1,
            duration_ms=result.get("latency_ms", 0),
        )
        return {**result, "status": status}

    @app.post("/api/terminals/{terminal_id}/exec")
    def exec_terminal(terminal_id: int, payload: ExecPayload) -> dict[str, Any]:
        term = db.get_terminal_with_secrets(terminal_id)
        if term is None:
            raise HTTPException(status_code=404, detail="Terminal not found")
        result = execute_command(
            term, command=payload.command, cwd=payload.cwd, timeout=payload.timeout
        )
        db.update_status(term["id"], "online" if result.get("exit_code", -1) != -1 else "offline")
        db.add_audit_log(
            term["id"],
            term["name"],
            "web",
            "run_command",
            command=payload.command,
            exit_code=result.get("exit_code"),
            duration_ms=result.get("duration_ms", 0),
        )
        return result

    @app.get("/api/logs")
    def get_logs(limit: int = 50) -> dict[str, Any]:
        return {"items": db.list_audit_logs(limit=min(max(limit, 1), 200))}

    @app.get("/api/mcp-config")
    def get_mcp_config() -> dict[str, Any]:
        bin_path = shutil.which("terminal-mcp")
        if not bin_path:
            candidate = Path(sys.executable).parent / "terminal-mcp"
            bin_path = str(candidate) if candidate.exists() else "terminal-mcp"
        config = {
            "mcpServers": {
                "terminal-mcp": {
                    "command": bin_path,
                    "args": [],
                }
            }
        }
        return {"config": config, "json": json.dumps(config, indent=2, ensure_ascii=False)}

    @app.websocket("/ws/terminal/{terminal_id}")
    async def ws_terminal(websocket: WebSocket, terminal_id: int) -> None:
        await websocket.accept()
        term = db.get_terminal_with_secrets(terminal_id)
        if term is None:
            await websocket.send_text("\r\n\x1b[31m终端不存在。\x1b[0m\r\n")
            await websocket.close()
            return

        if term.get("protocol") != "ssh":
            await websocket.send_text(
                "\r\n\x1b[33m本地终端请使用下方快捷命令栏执行命令。\x1b[0m\r\n"
            )
            await websocket.close()
            return

        client = None
        channel = None
        try:
            client = await asyncio.to_thread(create_ssh_client, term, 10)
            channel = await asyncio.to_thread(
                client.invoke_shell, "xterm-256color", 120, 32
            )
            channel.setblocking(False)
            db.update_status(term["id"], "online")
            db.add_audit_log(term["id"], term["name"], "web", "open_shell")

            async def forward_ssh_to_ws() -> None:
                while True:
                    if channel.recv_ready():
                        data = channel.recv(4096)
                        if not data:
                            break
                        await websocket.send_text(data.decode("utf-8", errors="replace"))
                    elif channel.exit_status_ready():
                        break
                    else:
                        await asyncio.sleep(0.02)

            async def forward_ws_to_ssh() -> None:
                while True:
                    msg = await websocket.receive_text()
                    if msg.startswith("{"):
                        try:
                            parsed = json.loads(msg)
                            if parsed.get("type") == "resize":
                                cols = int(parsed.get("cols", 120))
                                rows = int(parsed.get("rows", 32))
                                channel.resize_pty(width=cols, height=rows)
                                continue
                        except (ValueError, TypeError):
                            pass
                    channel.send(msg)

            task_read = asyncio.create_task(forward_ssh_to_ws())
            task_write = asyncio.create_task(forward_ws_to_ssh())
            done, pending = await asyncio.wait(
                [task_read, task_write], return_when=asyncio.FIRST_COMPLETED
            )
            for t in pending:
                t.cancel()
        except WebSocketDisconnect:
            pass
        except Exception as exc:
            db.update_status(term["id"], "offline")
            try:
                await websocket.send_text(f"\r\n\x1b[31m连接失败: {exc}\x1b[0m\r\n")
            except Exception:
                pass
        finally:
            if channel is not None:
                try:
                    channel.close()
                except Exception:
                    pass
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
            try:
                await websocket.close()
            except Exception:
                pass

    return app


def main() -> None:
    """Entry point for the Web UI server."""
    parser = argparse.ArgumentParser(description="Terminal MCP Web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=8765, help="Bind port")
    args = parser.parse_args()

    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
