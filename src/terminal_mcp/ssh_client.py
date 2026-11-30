"""SSH and local terminal execution helpers."""

from __future__ import annotations

import io
import os
import platform
import shlex
import subprocess
import time
from typing import Any

import paramiko

MAX_OUTPUT_CHARS = 50_000


def _truncate(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + f"\n... [truncated {len(text) - MAX_OUTPUT_CHARS} chars]"


def _load_private_key(auth_type: str, private_key: str, passphrase: str) -> paramiko.PKey:
    """Load an Ed25519, RSA, or ECDSA private key from file path or PEM text."""
    key_classes = (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey)
    pw = passphrase or None

    resolved_type = auth_type
    if auth_type == "key":
        resolved_type = "key_text" if private_key.strip().startswith("-----BEGIN") else "key_file"

    if resolved_type == "key_file":
        key_path = os.path.expanduser(private_key.strip())
        if not key_path or not os.path.exists(key_path):
            raise FileNotFoundError(f"Private key file not found: {key_path}")
        last_err: Exception | None = None
        for cls in key_classes:
            try:
                return cls.from_private_key_file(key_path, password=pw)
            except Exception as exc:
                last_err = exc
        raise ValueError(f"Unable to parse private key file '{key_path}': {last_err}")

    if resolved_type == "key_text":
        key_text = private_key.strip()
        if not key_text:
            raise ValueError("Private key content is empty")
        last_err = None
        for cls in key_classes:
            try:
                return cls.from_private_key(io.StringIO(key_text), password=pw)
            except Exception as exc:
                last_err = exc
        raise ValueError(f"Unable to parse private key content: {last_err}")

    raise ValueError(f"Unsupported key auth_type: {auth_type}")


def create_ssh_client(term: dict[str, Any], timeout: int = 10) -> paramiko.SSHClient:
    """Create and connect a Paramiko SSHClient for a terminal record."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    auth_type = term.get("auth_type", "password")
    kwargs: dict[str, Any] = {
        "hostname": term["host"],
        "port": int(term.get("port") or 22),
        "username": term.get("username") or None,
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
    }

    if auth_type == "password":
        kwargs["password"] = term.get("password", "")
        kwargs["look_for_keys"] = False
        kwargs["allow_agent"] = False
    elif auth_type in ("key", "key_file", "key_text"):
        raw_key = term.get("private_key", "").strip()
        if raw_key:
            kwargs["pkey"] = _load_private_key(
                auth_type,
                raw_key,
                term.get("passphrase", ""),
            )
            kwargs["look_for_keys"] = False
            kwargs["allow_agent"] = False
        else:
            kwargs["look_for_keys"] = True
            kwargs["allow_agent"] = True
    else:
        kwargs["look_for_keys"] = True
        kwargs["allow_agent"] = True

    client.connect(**kwargs)
    return client


def test_terminal_connection(term: dict[str, Any], timeout: int = 8) -> dict[str, Any]:
    """Test connectivity to a local or SSH terminal."""
    start = time.monotonic()
    protocol = term.get("protocol", "ssh")

    if protocol == "local":
        latency_ms = int((time.monotonic() - start) * 1000)
        return {
            "ok": True,
            "latency_ms": latency_ms,
            "info": f"{platform.system()} {platform.release()} ({platform.node()})",
        }

    client: paramiko.SSHClient | None = None
    try:
        client = create_ssh_client(term, timeout=timeout)
        _, stdout, stderr = client.exec_command("uname -srm && hostname", timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        latency_ms = int((time.monotonic() - start) * 1000)
        return {
            "ok": True,
            "latency_ms": latency_ms,
            "info": out or err or "Connected",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        if client is not None:
            client.close()


def execute_command(
    term: dict[str, Any],
    command: str,
    cwd: str = "",
    timeout: int = 30,
) -> dict[str, Any]:
    """Execute a shell command on a local or SSH terminal."""
    start = time.monotonic()
    protocol = term.get("protocol", "ssh")

    if protocol == "local":
        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=os.path.expanduser(cwd) if cwd else None,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            duration_ms = int((time.monotonic() - start) * 1000)
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "stdout": _truncate(proc.stdout),
                "stderr": _truncate(proc.stderr),
                "duration_ms": duration_ms,
            }
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": f"Command timed out after {timeout}s",
                "duration_ms": int((time.monotonic() - start) * 1000),
            }
        except Exception as exc:
            return {
                "ok": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": str(exc),
                "duration_ms": int((time.monotonic() - start) * 1000),
            }

    client: paramiko.SSHClient | None = None
    try:
        client = create_ssh_client(term, timeout=min(timeout, 15))
        full_cmd = f"cd {shlex.quote(cwd)} && {command}" if cwd else command
        _, stdout, stderr = client.exec_command(full_cmd, timeout=timeout)
        exit_code = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        duration_ms = int((time.monotonic() - start) * 1000)
        return {
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "stdout": _truncate(out),
            "stderr": _truncate(err),
            "duration_ms": duration_ms,
        }
    except Exception as exc:
        return {
            "ok": False,
            "exit_code": -1,
            "stdout": "",
            "stderr": str(exc),
            "duration_ms": int((time.monotonic() - start) * 1000),
        }
    finally:
        if client is not None:
            client.close()


def sftp_upload(term: dict[str, Any], local_path: str, remote_path: str) -> dict[str, Any]:
    """Upload a local file to a remote SSH terminal via SFTP."""
    if term.get("protocol", "ssh") != "ssh":
        return {"ok": False, "error": "SFTP upload is only supported for SSH terminals"}

    src = os.path.expanduser(local_path)
    if not os.path.isfile(src):
        return {"ok": False, "error": f"Local file not found: {src}"}

    client: paramiko.SSHClient | None = None
    try:
        client = create_ssh_client(term, timeout=15)
        sftp = client.open_sftp()
        try:
            sftp.put(src, remote_path)
        finally:
            sftp.close()
        return {"ok": True, "local_path": src, "remote_path": remote_path}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        if client is not None:
            client.close()


def sftp_download(term: dict[str, Any], remote_path: str, local_path: str) -> dict[str, Any]:
    """Download a file from a remote SSH terminal via SFTP."""
    if term.get("protocol", "ssh") != "ssh":
        return {"ok": False, "error": "SFTP download is only supported for SSH terminals"}

    dst = os.path.expanduser(local_path)
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)

    client: paramiko.SSHClient | None = None
    try:
        client = create_ssh_client(term, timeout=15)
        sftp = client.open_sftp()
        try:
            sftp.get(remote_path, dst)
        finally:
            sftp.close()
        return {"ok": True, "remote_path": remote_path, "local_path": dst}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        if client is not None:
            client.close()
