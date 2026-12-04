"""Resolve validated assessment credentials without exposing secrets to the model."""
from __future__ import annotations

import csv
from pathlib import Path

from sentinel.schemas import Assessment
from sentinel.state_store import StateStore


def recovered_ftp_credentials(
    assessment: Assessment, store: StateStore, evidence_dir: Path,
) -> tuple[str, str] | None:
    """Return the newest USER/PASS pair from bounded TShark evidence."""
    allowed_root = (evidence_dir / assessment.assessment_id).resolve()
    for invocation in reversed(store.list_invocations(assessment.assessment_id)):
        if invocation.tool_name != "tshark" or invocation.operation != "protocol_details":
            continue
        if not invocation.stdout_path:
            continue
        path = Path(invocation.stdout_path).resolve()
        if (
            not path.is_relative_to(allowed_root)
            or not path.is_file()
            or path.stat().st_size > 5 * 1024 * 1024
        ):
            continue
        username: str | None = None
        try:
            with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                for row in csv.DictReader(handle):
                    command = (row.get("ftp.request.command") or "").upper()
                    argument = row.get("ftp.request.arg") or ""
                    if command == "USER":
                        username = argument
                    elif command == "PASS" and username and argument:
                        return username, argument
        except (OSError, csv.Error):
            continue
    return None
