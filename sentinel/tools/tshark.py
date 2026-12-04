"""Bounded TShark workflows for authorized live traffic and PCAP files."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from sentinel.schemas import ActionRisk
from sentinel.tools.base import OperationSpec, ToolAdapter


_MAX_CAPTURE_SIZE = 512 * 1024 * 1024
_CAPTURE_SUFFIXES = {".pcap", ".pcapng", ".cap"}


def _validated_capture_path(value: str) -> str:
    path = Path(value.strip().strip('"')).expanduser().resolve()
    if path.suffix.lower() not in _CAPTURE_SUFFIXES:
        raise ValueError("capture must use .pcap, .pcapng, or .cap")
    if not path.is_file():
        raise ValueError(f"capture file does not exist: {path}")
    if path.stat().st_size > _MAX_CAPTURE_SIZE:
        raise ValueError("capture exceeds the 512 MiB analysis limit")
    return str(path)


class ListInterfacesArgs(BaseModel):
    pass


class LiveSummaryArgs(BaseModel):
    target: str
    interface: str = "1"
    duration_seconds: int = Field(default=15, ge=5, le=60)
    max_packets: int = Field(default=2000, ge=1, le=5000)

    @field_validator("target")
    @classmethod
    def _target(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", value):
            raise ValueError("target must be an IPv4 address")
        if any(int(part) > 255 for part in value.split(".")):
            raise ValueError("invalid IPv4 address")
        return value

    @field_validator("interface")
    @classmethod
    def _interface(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"\d{1,2}", value) or value == "0":
            raise ValueError("interface must be a TShark interface number from list_interfaces")
        return value


class FileSummaryArgs(BaseModel):
    path: str

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return _validated_capture_path(value)


class ProtocolDetailsArgs(FileSummaryArgs):
    focus: Literal["http", "ftp", "dns", "tcp"]
    max_packets: int = Field(default=200, ge=1, le=1000)


class TSharkTool(ToolAdapter):
    name = "tshark"
    binary = "tshark"

    @staticmethod
    def _executable() -> str:
        found = shutil.which("tshark")
        if found:
            return found
        roots = [
            os.environ.get("ProgramFiles"),
            os.environ.get("ProgramW6432"),
            os.environ.get("ProgramFiles(x86)"),
            str(Path(os.environ["LOCALAPPDATA"]) / "Programs")
            if os.environ.get("LOCALAPPDATA") else None,
            r"C:\Program Files",
        ]
        for root in dict.fromkeys(item for item in roots if item):
            candidate = Path(root) / "Wireshark" / "tshark.exe"
            if candidate.is_file():
                return str(candidate)
        return "tshark"

    def resolve_binary(self, binary: str) -> str:
        if binary == self.binary:
            return self._executable()
        return super().resolve_binary(binary)

    def dependency_self_test_argv(self, binary: str) -> list[str]:
        if binary == self.binary:
            return [self._executable(), "--version"]
        return super().dependency_self_test_argv(binary)

    def is_installed(self) -> bool:
        executable = self._executable()
        return executable != "tshark" or shutil.which(executable) is not None

    def is_operation_installed(self, operation: OperationSpec) -> bool:
        return self.is_installed() and Path(self._dumpcap_executable()).is_file()

    @classmethod
    def _dumpcap_executable(cls) -> str:
        tshark = Path(cls._executable())
        if tshark.name.lower() != "tshark":
            candidate = tshark.with_name("dumpcap.exe")
            if candidate.is_file():
                return str(candidate)
        found = shutil.which("dumpcap")
        return found or "dumpcap"

    def self_test_argv(self) -> list[str]:
        # Running dumpcap directly avoids a Windows stdio-redirection issue in
        # TShark's child process while still testing the real capture backend.
        return [self._dumpcap_executable(), "-D"]

    def register_operations(self) -> None:
        self._op(OperationSpec(
            name="list_interfaces",
            description="List capture interfaces and their TShark interface numbers.",
            args_model=ListInterfacesArgs,
            risk=ActionRisk.SAFE,
            build_argv=lambda _a: [self._dumpcap_executable(), "-D"],
        ))
        self._op(OperationSpec(
            name="live_summary",
            description=(
                "Capture only traffic involving the authorized target for 5-60 seconds, "
                "then report protocol hierarchy, IP endpoints, and TCP/UDP conversations."
            ),
            args_model=LiveSummaryArgs,
            risk=ActionRisk.INTRUSIVE,
            build_argv=lambda a: [
                sys.executable, "-m", "sentinel.tshark_runner",
                "--tshark", self._executable(),
                "--dumpcap", self._dumpcap_executable(),
                "--interface", a.interface,
                "--target", a.target,
                "--duration", str(a.duration_seconds),
                "--max-packets", str(a.max_packets),
            ],
        ))
        self._op(OperationSpec(
            name="file_summary",
            description=(
                "Read a local PCAP/PCAPNG file and summarize protocol hierarchy, endpoints, "
                "and TCP/UDP conversations without displaying packet payloads."
            ),
            args_model=FileSummaryArgs,
            risk=ActionRisk.SAFE,
            build_argv=lambda a: [
                self._executable(), "-r", a.path, "-q",
                "-z", "io,phs", "-z", "endpoints,ip",
                "-z", "conv,tcp", "-z", "conv,udp",
            ],
        ))
        self._op(OperationSpec(
            name="protocol_details",
            description=(
                "Read bounded HTTP, FTP, DNS, or TCP fields from a local capture. "
                "May expose credentials or other sensitive traffic and requires approval."
            ),
            args_model=ProtocolDetailsArgs,
            risk=ActionRisk.INTRUSIVE,
            build_argv=self._protocol_argv,
        ))

    def _protocol_argv(self, args: ProtocolDetailsArgs) -> list[str]:
        fields = {
            "http": [
                "frame.number", "ip.src", "ip.dst", "http.request.method",
                "http.host", "http.request.uri", "http.response.code",
            ],
            "ftp": [
                "frame.number", "ip.src", "ip.dst", "ftp.request.command",
                "ftp.request.arg", "ftp.response.code", "ftp.response.arg",
            ],
            "dns": [
                "frame.number", "ip.src", "ip.dst", "dns.qry.name",
                "dns.a", "dns.aaaa",
            ],
            "tcp": [
                "frame.number", "ip.src", "tcp.srcport", "ip.dst",
                "tcp.dstport", "tcp.flags", "tcp.len",
            ],
        }[args.focus]
        argv = [
            self._executable(), "-r", args.path,
            "-Y", args.focus, "-c", str(args.max_packets),
            "-T", "fields", "-E", "header=y", "-E", "separator=,",
        ]
        for field in fields:
            argv.extend(["-e", field])
        return argv

    def version(self) -> str | None:
        try:
            result = subprocess.run(
                [self._executable(), "--version"], capture_output=True,
                text=True, timeout=5, shell=False,
            )
            return result.stdout.splitlines()[0].strip() if result.stdout else None
        except Exception:
            return None
