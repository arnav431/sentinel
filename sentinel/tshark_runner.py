"""Internal live-capture bridge for Windows-friendly TShark execution.

TShark launches dumpcap itself for live capture. On some Windows builds that
child fails when TShark stdout/stderr are redirected. Sentinel therefore runs
dumpcap directly into a temporary capture and then runs TShark read-only over
that file. All arguments arrive from validated adapter models.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--tshark", required=True)
    parser.add_argument("--dumpcap", required=True)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--duration", required=True, type=int)
    parser.add_argument("--max-packets", required=True, type=int)
    args = parser.parse_args()

    handle = tempfile.NamedTemporaryFile(prefix="sentinel-live-", suffix=".pcapng", delete=False)
    capture_path = Path(handle.name)
    handle.close()
    try:
        capture = subprocess.run(
            [
                args.dumpcap, "-i", args.interface,
                "-a", f"duration:{args.duration}",
                "-c", str(args.max_packets),
                "-f", f"host {args.target}",
                "-w", str(capture_path), "-q",
            ],
            capture_output=True, text=True, shell=False,
            timeout=args.duration + 15,
        )
        if capture.returncode != 0:
            sys.stderr.write(capture.stderr or capture.stdout or "dumpcap failed\n")
            return capture.returncode or 1

        analysis = subprocess.run(
            [
                args.tshark, "-r", str(capture_path), "-q",
                "-z", "io,phs", "-z", "endpoints,ip",
                "-z", "conv,tcp", "-z", "conv,udp",
            ],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        sys.stdout.write(analysis.stdout)
        sys.stderr.write(analysis.stderr)
        return analysis.returncode
    finally:
        capture_path.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
