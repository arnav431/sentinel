"""Single-attempt SSH authentication verifier used by the SSH adapter."""
from __future__ import annotations

import argparse
import os
import sys
import threading
import time


def _bridge_terminal(channel) -> int:
    """Bridge the local console to an already-open Paramiko shell channel."""
    stop = threading.Event()

    def copy_output() -> None:
        try:
            while not stop.is_set():
                data = channel.recv(4096)
                if not data:
                    break
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
        finally:
            stop.set()

    reader = threading.Thread(target=copy_output, daemon=True)
    reader.start()
    try:
        if os.name == "nt":
            import msvcrt
            while not stop.is_set() and not channel.closed:
                if msvcrt.kbhit():
                    char = msvcrt.getwch()
                    if char in {"\x00", "\xe0"}:
                        msvcrt.getwch()
                        continue
                    channel.send("\r" if char == "\r" else char)
                else:
                    time.sleep(0.02)
        else:
            import select
            while not stop.is_set() and not channel.closed:
                readable, _, _ = select.select([channel, sys.stdin], [], [], 0.1)
                if sys.stdin in readable:
                    data = os.read(sys.stdin.fileno(), 1024)
                    if not data:
                        break
                    channel.send(data)
    except KeyboardInterrupt:
        channel.send("\x03")
    finally:
        stop.set()
        channel.close()
        reader.join(timeout=1)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--username", required=True)
    parser.add_argument("--command", default="id")
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--find-flags", action="store_true")
    args = parser.parse_args()

    password = os.environ.pop("SENTINEL_SSH_PASSWORD", "")
    if not password:
        sys.stderr.write("SSH credential verification requires a password.\n")
        return 2

    try:
        import paramiko
    except ImportError:
        sys.stderr.write("Paramiko is not installed. Install project dependencies first.\n")
        return 2

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=args.host,
            port=args.port,
            username=args.username,
            password=password,
            timeout=10,
            banner_timeout=10,
            auth_timeout=10,
            allow_agent=False,
            look_for_keys=False,
        )
        if args.interactive:
            print("Connected. This terminal is now attached to the target; type 'exit' to return.")
            channel = client.invoke_shell(term="xterm", width=120, height=40)
            return _bridge_terminal(channel)

        command = args.command
        if args.find_flags:
            command = (
                "find / -xdev "
                "\\( -path /proc -o -path /sys -o -path /dev -o -path /run \\) -prune -o "
                "-type f \\( -name user.txt -o -name root.txt \\) -print "
                "2>/dev/null | head -n 20"
            )
        _stdin, stdout, stderr = client.exec_command(command, timeout=10)
        output = stdout.read(1024 * 1024).decode("utf-8", errors="replace").strip()
        error = stderr.read(4096).decode("utf-8", errors="replace").strip()
        status = stdout.channel.recv_exit_status()
        if status != 0:
            if output:
                print(output)
            if error:
                sys.stderr.write(error + "\n")
            return status if 0 < status <= 255 else 4
        if output:
            print(output)
        if error:
            sys.stderr.write(error + "\n")
        return 0
    except paramiko.AuthenticationException:
        sys.stderr.write("SSH authentication failed.\n")
        return 3
    except Exception as exc:
        sys.stderr.write(f"SSH verification error: {type(exc).__name__}: {exc}\n")
        return 4
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
