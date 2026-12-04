from __future__ import annotations

import sys

import pytest
from pydantic import BaseModel, ValidationError

from sentinel.schemas import ActionRisk
from sentinel.tools.base import OperationSpec, ToolAdapter, default_registry
from sentinel.tools.nmap import DiscoverArgs, parse_nmap_xml
from sentinel.tools.http import ContentDiscoveryArgs, FetchArgs
from sentinel.tools.tshark import FileSummaryArgs, LiveSummaryArgs, ProtocolDetailsArgs
from sentinel.tools.nuclei import NucleiScanArgs
from sentinel.tools.ssh import ExecuteCommandArgs, VerifyCredentialsArgs

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
<host>
<status state="up"/>
<address addr="10.10.10.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22">
<state state="open"/>
<service name="ssh" product="OpenSSH" version="8.2p1"/>
</port>
<port protocol="tcp" portid="80">
<state state="open"/>
<service name="http" product="Apache httpd" version="2.4.41"/>
</port>
</ports>
</host>
</nmaprun>
"""


def test_nmap_discover_rejects_shell_metacharacters():
    with pytest.raises(ValidationError):
        DiscoverArgs(target="10.10.10.5; rm -rf /")


def test_nmap_discover_accepts_valid_ip():
    args = DiscoverArgs(target="10.10.10.5")
    assert args.target == "10.10.10.5"


def test_http_fetch_rejects_non_http_scheme():
    with pytest.raises(ValidationError):
        FetchArgs(url="file:///etc/passwd")


def test_http_page_fetch_is_available_and_bounded():
    registry = default_registry()
    tool, operation = registry.resolve("http", "fetch_page")
    args = FetchArgs(url="http://10.10.10.5/")
    argv = operation.build_argv(args)

    assert tool.name == "http"
    assert "--max-filesize" in argv
    assert "1048576" in argv


def test_http_content_discovery_rejects_bad_wordlist_path():
    with pytest.raises(ValidationError):
        ContentDiscoveryArgs(url="http://10.10.10.5/", wordlist="$(cat /etc/shadow)")


def test_nuclei_enforces_approved_tag_allowlist():
    with pytest.raises(ValidationError):
        NucleiScanArgs(url="http://10.10.10.5/", tags="rce,exploit")
    ok = NucleiScanArgs(url="http://10.10.10.5/", tags="tech,exposures")
    assert "tech" in ok.tags


def test_parse_nmap_xml_extracts_services():
    result = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert len(result["hosts"]) == 1
    host = result["hosts"][0]
    assert host["address"] == "10.10.10.5"
    assert len(host["ports"]) == 2
    ssh_port = next(p for p in host["ports"] if p["port"] == 22)
    assert ssh_port["service_name"] == "ssh"
    assert ssh_port["product"] == "OpenSSH"


def test_parse_nmap_xml_handles_malformed_input_gracefully():
    result = parse_nmap_xml("not xml at all <<<")
    assert result["hosts"] == []
    assert "parse_error" in result


def test_registry_has_expected_tools():
    registry = default_registry()
    names = {t.name for t in registry.all()}
    assert {"nmap", "http", "ssh", "ftp", "smb", "dns", "nuclei", "zap", "tshark"}.issubset(names)


def test_ssh_reports_every_executable_dependency():
    ssh = default_registry().get("ssh")

    assert ssh is not None
    assert ssh.dependency_binaries() == ["nmap", sys.executable]


def test_resolve_unknown_tool_raises():
    registry = default_registry()
    with pytest.raises(KeyError):
        registry.resolve("doesnotexist", "op")


def test_resolve_unknown_operation_raises():
    registry = default_registry()
    with pytest.raises(KeyError):
        registry.resolve("nmap", "doesnotexist")


def test_tshark_file_summary_accepts_existing_capture(tmp_path):
    capture = tmp_path / "lab.pcapng"
    capture.write_bytes(b"not-a-real-capture")
    args = FileSummaryArgs(path=str(capture))
    _, operation = default_registry().resolve("tshark", "file_summary")
    argv = operation.build_argv(args)

    assert "-r" in argv
    assert str(capture.resolve()) in argv
    assert "-z" in argv


def test_tshark_rejects_non_capture_and_missing_files(tmp_path):
    text_file = tmp_path / "notes.txt"
    text_file.write_text("hello")
    with pytest.raises(ValidationError):
        FileSummaryArgs(path=str(text_file))
    with pytest.raises(ValidationError):
        FileSummaryArgs(path=str(tmp_path / "missing.pcap"))


def test_tshark_live_capture_is_bounded_and_target_filtered():
    args = LiveSummaryArgs(
        target="10.10.10.5", interface="2", duration_seconds=10, max_packets=100,
    )
    _, operation = default_registry().resolve("tshark", "live_summary")
    argv = operation.build_argv(args)

    assert "sentinel.tshark_runner" in argv
    assert "10" in argv
    assert "100" in argv
    assert "10.10.10.5" in argv


def test_tshark_finds_standard_windows_install(monkeypatch, tmp_path):
    from sentinel.tools.tshark import TSharkTool

    executable = tmp_path / "Wireshark" / "tshark.exe"
    executable.parent.mkdir()
    executable.write_bytes(b"")
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setattr("sentinel.tools.tshark.shutil.which", lambda _name: None)

    tool = TSharkTool()

    assert tool.resolve_binary("tshark") == str(executable)
    assert tool.is_binary_installed("tshark")
    assert tool.dependency_self_test_argv("tshark") == [str(executable), "--version"]


def test_tshark_protocol_details_use_fixed_fields(tmp_path):
    capture = tmp_path / "lab.pcap"
    capture.write_bytes(b"capture")
    args = ProtocolDetailsArgs(path=str(capture), focus="ftp", max_packets=50)
    _, operation = default_registry().resolve("tshark", "protocol_details")
    argv = operation.build_argv(args)

    assert argv[argv.index("-Y") + 1] == "ftp"
    assert "ftp.request.command" in argv
    assert "ftp.request.arg" in argv


class _NoArgs(BaseModel):
    pass


class _PythonVersionTool(ToolAdapter):
    name = "python-test"
    binary = sys.executable
    self_test_args = ("--version",)

    def register_operations(self):
        self._op(OperationSpec(
            name="version", description="test", args_model=_NoArgs,
            risk=ActionRisk.SAFE, build_argv=lambda _a: self.self_test_argv(),
        ))


def test_default_adapter_version_uses_bounded_smoke_test():
    version = _PythonVersionTool().version()

    assert version is not None
    assert version.startswith("Python ")


def test_ssh_password_is_environment_only_and_not_in_argv():
    password = "lab-secret-password!"
    args = VerifyCredentialsArgs(
        host="10.10.10.5", port=22, username="nathan", password=password,
    )
    _, operation = default_registry().resolve("ssh", "verify_credentials")
    argv = operation.build_argv(args)
    environment = operation.build_env(args)

    assert password not in argv
    assert environment == {"SENTINEL_SSH_PASSWORD": password}
    assert argv[-1] == "nathan"


def test_ssh_remote_command_is_an_argument_not_a_local_shell():
    args = ExecuteCommandArgs(
        host="10.10.10.5", port=22, username="nathan", password="secret",
        command="printf 'hello' | wc -c",
    )
    _, operation = default_registry().resolve("ssh", "execute_command")
    argv = operation.build_argv(args)
    assert argv[argv.index("--command") + 1] == "printf 'hello' | wc -c"
    assert operation.risk == ActionRisk.INTRUSIVE


def test_ssh_interactive_shell_is_explicit_and_intrusive():
    args = VerifyCredentialsArgs(
        host="10.10.10.5", port=22, username="nathan", password="secret",
    )
    _, operation = default_registry().resolve("ssh", "interactive_shell")
    argv = operation.build_argv(args)
    assert "--interactive" in argv
    assert operation.interactive is True
    assert operation.risk == ActionRisk.INTRUSIVE
    assert "secret" not in argv


def test_ssh_flag_search_is_fixed_bounded_and_intrusive():
    args = VerifyCredentialsArgs(
        host="10.10.10.5", port=22, username="nathan", password="secret",
    )
    _, operation = default_registry().resolve("ssh", "find_flags")
    argv = operation.build_argv(args)

    assert argv[-1] == "--find-flags"
    assert operation.risk == ActionRisk.INTRUSIVE
    assert "secret" not in argv
