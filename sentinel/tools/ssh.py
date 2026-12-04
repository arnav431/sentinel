from __future__ import annotations

import importlib.util
import re
import sys

from pydantic import BaseModel, field_validator

from sentinel.schemas import ActionRisk
from sentinel.tools.base import OperationSpec, ToolAdapter

_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]+$")


class BannerArgs(BaseModel):
    host: str
    port: int = 22

    @field_validator("host")
    @classmethod
    def _vh(cls, v: str) -> str:
        v = v.strip()
        if not _HOST_RE.match(v):
            raise ValueError(f"invalid host: {v!r}")
        return v

    @field_validator("port")
    @classmethod
    def _vp(cls, v: int) -> int:
        if not (1 <= v <= 65535):
            raise ValueError("port out of range")
        return v


class VerifyCredentialsArgs(BannerArgs):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
            raise ValueError("invalid SSH username")
        return value

    @field_validator("password")
    @classmethod
    def _password(cls, value: str) -> str:
        if not (1 <= len(value) <= 512):
            raise ValueError("password must contain 1-512 characters")
        return value


class ExecuteCommandArgs(VerifyCredentialsArgs):
    command: str

    @field_validator("command")
    @classmethod
    def _command(cls, value: str) -> str:
        value = value.strip()
        if not value or len(value) > 2048:
            raise ValueError("SSH command must contain 1-2048 characters")
        if any(ord(char) < 32 and char not in "\t" for char in value):
            raise ValueError("SSH command cannot contain control characters")
        return value

class SshTool(ToolAdapter):
    """SSH inspection plus one approval-gated supplied-credential check."""

    name = "ssh"
    binary = "nmap"

    def register_operations(self) -> None:
        self._op(OperationSpec(
            name="banner_grab",
            description="Grab the SSH banner and enumerate supported key exchange/host key "
                        "algorithms via nmap NSE (read-only, no auth attempted).",
            args_model=BannerArgs,
            risk=ActionRisk.SAFE,
            build_argv=lambda a: [
                "nmap", "-Pn", "-p", str(a.port),
                "--script", "ssh2-enum-algos,ssh-hostkey",
                "-oN", "-", a.host,
            ],
        ))
        self._op(OperationSpec(
            name="verify_credentials",
            description=(
                "Attempt exactly one supplied username/password pair against in-scope SSH, "
                "then run only the benign `id` command. No brute force or interactive shell."
            ),
            args_model=VerifyCredentialsArgs,
            risk=ActionRisk.INTRUSIVE,
            binary=sys.executable,
            build_argv=lambda a: [
                sys.executable, "-m", "sentinel.ssh_runner",
                "--host", a.host, "--port", str(a.port), "--username", a.username,
            ],
            build_env=lambda a: {"SENTINEL_SSH_PASSWORD": a.password},
        ))
        self._op(OperationSpec(
            name="interactive_shell",
            description=(
                "Open a manual interactive SSH terminal on the authorized target. "
                "The user controls the session directly until it exits."
            ),
            args_model=VerifyCredentialsArgs,
            risk=ActionRisk.INTRUSIVE,
            binary=sys.executable,
            build_argv=lambda a: [
                sys.executable, "-m", "sentinel.ssh_runner",
                "--host", a.host, "--port", str(a.port), "--username", a.username,
                "--interactive",
            ],
            build_env=lambda a: {"SENTINEL_SSH_PASSWORD": a.password},
            interactive=True,
        ))
        self._op(OperationSpec(
            name="execute_command",
            description=(
                "Run one operator-supplied command over SSH on the authorized target and "
                "return its stdout/stderr. Every command requires explicit approval."
            ),
            args_model=ExecuteCommandArgs,
            risk=ActionRisk.INTRUSIVE,
            binary=sys.executable,
            build_argv=lambda a: [
                sys.executable, "-m", "sentinel.ssh_runner",
                "--host", a.host, "--port", str(a.port), "--username", a.username,
                "--command", a.command,
            ],
            build_env=lambda a: {"SENTINEL_SSH_PASSWORD": a.password},
        ))
        self._op(OperationSpec(
            name="find_flags",
            description=(
                "After successful authentication, search a bounded set of common lab "
                "directories for files named user.txt or root.txt. Does not read file contents."
            ),
            args_model=VerifyCredentialsArgs,
            risk=ActionRisk.INTRUSIVE,
            binary=sys.executable,
            build_argv=lambda a: [
                sys.executable, "-m", "sentinel.ssh_runner",
                "--host", a.host, "--port", str(a.port), "--username", a.username,
                "--find-flags",
            ],
            build_env=lambda a: {"SENTINEL_SSH_PASSWORD": a.password},
        ))

    def is_operation_installed(self, operation: OperationSpec) -> bool:
        if operation.name in {"verify_credentials", "execute_command", "interactive_shell", "find_flags"}:
            return importlib.util.find_spec("paramiko") is not None
        return super().is_operation_installed(operation)
