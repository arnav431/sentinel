"""Structured capture of user.txt/root.txt evidence from approved SSH commands."""
from __future__ import annotations

import json
import re
from pathlib import PurePosixPath


_FLAG_COMMAND = re.compile(
    r"^cat\s+(?:--\s+)?(?P<quote>['\"]?)(?P<path>[A-Za-z0-9_./-]*(?:user|root)\.txt)(?P=quote)$",
    re.IGNORECASE,
)
_FLAG_VALUE = re.compile(r"^(?:[A-Fa-f0-9]{32,64}|(?:flag|htb)\{[^\r\n]{1,200}\})$")


def parse_flag_capture(
    command: str, stdout: str, *, host: str, username: str,
) -> dict[str, str] | None:
    """Return structured evidence only for a narrow flag-read command/result pair."""
    match = _FLAG_COMMAND.fullmatch(command.strip())
    value = stdout.strip()
    if match is None or not _FLAG_VALUE.fullmatch(value):
        return None
    path = match.group("path")
    filename = PurePosixPath(path).name.lower()
    return {
        "filename": filename,
        "path": path,
        "value": value,
        "host": host,
        "username": username,
        "method": "TShark credential recovery -> SSH authentication -> approved file read",
    }


def extract_flag_captures(outputs: list[dict]) -> list[dict[str, str]]:
    """Read validated structured capture records from report output data."""
    captures: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    required = {"filename", "path", "value", "host", "username", "method"}
    for output in outputs:
        if output.get("kind") != "flag_capture":
            continue
        try:
            item = json.loads(output.get("content") or "{}")
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(item, dict) or not required.issubset(item):
            continue
        normalized = {key: str(item[key]) for key in required}
        key = (normalized["filename"], normalized["value"], normalized["host"])
        if key not in seen:
            seen.add(key)
            normalized["captured_at"] = str(output.get("created_at") or "")
            captures.append(normalized)
    return captures
