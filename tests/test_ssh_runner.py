import sys
from types import SimpleNamespace


def test_ssh_runner_makes_one_password_attempt_and_runs_only_id(monkeypatch, capsys):
    from sentinel import ssh_runner

    calls = {"connect": 0, "command": []}

    class Channel:
        def recv_exit_status(self):
            return 0

    class Stream:
        channel = Channel()

        def read(self, _limit):
            return b"uid=1000(nathan) gid=1000(nathan)"

    class FakeClient:
        def set_missing_host_key_policy(self, _policy):
            pass

        def connect(self, **kwargs):
            calls["connect"] += 1
            assert kwargs["password"] == "secret"
            assert kwargs["allow_agent"] is False
            assert kwargs["look_for_keys"] is False

        def exec_command(self, command, timeout):
            calls["command"].append(command)
            return None, Stream(), Stream()

        def close(self):
            pass

    fake_paramiko = SimpleNamespace(
        SSHClient=FakeClient,
        AutoAddPolicy=lambda: object(),
        AuthenticationException=type("AuthenticationException", (Exception,), {}),
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake_paramiko)
    monkeypatch.setenv("SENTINEL_SSH_PASSWORD", "secret")
    monkeypatch.setattr(
        sys, "argv",
        ["ssh_runner", "--host", "10.10.10.5", "--port", "22", "--username", "nathan"],
    )

    assert ssh_runner.main() == 0
    assert calls == {"connect": 1, "command": ["id"]}
    assert "secret" not in capsys.readouterr().out


def test_ssh_runner_executes_requested_command_and_returns_output(monkeypatch, capsys):
    from sentinel import ssh_runner

    commands = []
    class Channel:
        def recv_exit_status(self): return 0
    class Stream:
        channel = Channel()
        def read(self, _limit): return b"remote-result"
    class Client:
        def set_missing_host_key_policy(self, _policy): pass
        def connect(self, **_kwargs): pass
        def exec_command(self, command, timeout):
            commands.append(command)
            return None, Stream(), Stream()
        def close(self): pass
    fake = SimpleNamespace(
        SSHClient=Client, AutoAddPolicy=lambda: object(),
        AuthenticationException=type("AuthenticationException", (Exception,), {}),
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake)
    monkeypatch.setenv("SENTINEL_SSH_PASSWORD", "secret")
    monkeypatch.setattr(sys, "argv", [
        "ssh_runner", "--host", "10.10.10.5", "--port", "22",
        "--username", "nathan", "--command", "uname -a",
    ])
    assert ssh_runner.main() == 0
    assert commands == ["uname -a"]
    assert "remote-result" in capsys.readouterr().out


def test_ssh_runner_opens_interactive_channel(monkeypatch):
    from sentinel import ssh_runner

    channel = object()
    bridged = []
    class Client:
        def set_missing_host_key_policy(self, _policy): pass
        def connect(self, **_kwargs): pass
        def invoke_shell(self, **kwargs):
            assert kwargs == {"term": "xterm", "width": 120, "height": 40}
            return channel
        def close(self): pass
    fake = SimpleNamespace(
        SSHClient=Client, AutoAddPolicy=lambda: object(),
        AuthenticationException=type("AuthenticationException", (Exception,), {}),
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake)
    monkeypatch.setenv("SENTINEL_SSH_PASSWORD", "secret")
    monkeypatch.setattr(ssh_runner, "_bridge_terminal", lambda value: bridged.append(value) or 0)
    monkeypatch.setattr(sys, "argv", [
        "ssh_runner", "--host", "10.10.10.5", "--port", "22",
        "--username", "nathan", "--interactive",
    ])
    assert ssh_runner.main() == 0
    assert bridged == [channel]


def test_ssh_runner_uses_fixed_bounded_flag_search(monkeypatch, capsys):
    from sentinel import ssh_runner

    commands = []
    class Channel:
        def recv_exit_status(self): return 0
    class Stream:
        channel = Channel()
        def read(self, _limit): return b"/home/nathan/user.txt"
    class Client:
        def set_missing_host_key_policy(self, _policy): pass
        def connect(self, **_kwargs): pass
        def exec_command(self, command, timeout):
            commands.append(command)
            return None, Stream(), Stream()
        def close(self): pass
    fake = SimpleNamespace(
        SSHClient=Client, AutoAddPolicy=lambda: object(),
        AuthenticationException=type("AuthenticationException", (Exception,), {}),
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake)
    monkeypatch.setenv("SENTINEL_SSH_PASSWORD", "secret")
    monkeypatch.setattr(sys, "argv", [
        "ssh_runner", "--host", "10.10.10.5", "--port", "22",
        "--username", "nathan", "--find-flags",
    ])

    assert ssh_runner.main() == 0
    assert len(commands) == 1
    assert "find / -xdev" in commands[0]
    assert "-path /proc" in commands[0]
    assert "-path /sys" in commands[0]
    assert "user.txt" in commands[0]
    assert "root.txt" in commands[0]
    assert "/home/nathan/user.txt" in capsys.readouterr().out
