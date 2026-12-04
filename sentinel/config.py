"""Central configuration, overridable via environment variables."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


def _bool(env_name: str, default: bool) -> bool:
    val = os.environ.get(env_name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _env_path(name: str) -> str | None:
    val = os.environ.get(name, "").strip()
    return val or None


def _is_windows() -> bool:
    return os.name == "nt"


def user_config_dir() -> Path:
    """Return Sentinel's per-user configuration directory."""
    override = _env_path("SENTINEL_CONFIG_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if _is_windows() and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "Sentinel"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Sentinel"
    xdg_home = os.environ.get("XDG_CONFIG_HOME")
    return (Path(xdg_home) if xdg_home else Path.home() / ".config") / "sentinel"


def user_data_dir() -> Path:
    """Return Sentinel's per-user runtime-data directory."""
    override = _env_path("SENTINEL_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if _is_windows() and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "Sentinel" / "data"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Sentinel" / "data"
    xdg_home = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg_home) if xdg_home else Path.home() / ".local" / "share") / "sentinel"


def user_config_path() -> Path:
    return user_config_dir() / ".env"


_CONFIG_TEMPLATE = """# Sentinel user configuration
OPENROUTER_API_KEY=
OPENROUTER_MODEL=nvidia/nemotron-3.5-lightning:free
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1

SENTINEL_TOOL_TIMEOUT_S=180
SENTINEL_MAX_ITERATIONS=40
SENTINEL_MAX_OUTPUT_BYTES=5242880
SENTINEL_MAX_CONCURRENT_TASKS=1
SENTINEL_REQUIRE_APPROVAL=true
SENTINEL_ALLOW_NETWORK_LOOKUPS=false
"""


def ensure_user_config() -> tuple[Path, bool]:
    """Create the editable per-user config template when it is missing."""
    path = user_config_path()
    if path.exists():
        return path, False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_CONFIG_TEMPLATE, encoding="utf-8")
    return path, True


def _load_configuration() -> None:
    """Load local then user config while preserving process-env precedence."""
    process_environment = dict(os.environ)
    load_dotenv()
    load_dotenv(user_config_path(), override=True)
    os.environ.update(process_environment)


# Precedence: process environment > per-user .env > repository-local .env.
_load_configuration()


@dataclass
class Settings:
    data_dir: Path
    db_path: Path
    evidence_dir: Path
    reports_dir: Path

    openrouter_api_key: str = field(default_factory=lambda: os.environ.get("OPENROUTER_API_KEY", ""))
    openrouter_base_url: str = field(default_factory=lambda: os.environ.get("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"))
    openrouter_model: str = field(default_factory=lambda: os.environ.get("OPENROUTER_MODEL", "nvidia/nemotron-3.5-lightning:free"))
    knowledge_dir: Path = field(default_factory=lambda: Path(os.environ.get("SENTINEL_KNOWLEDGE_DIR", "./knowledge")).resolve())
    knowledge_db_path: Path | None = field(default_factory=lambda: Path(os.environ["SENTINEL_KNOWLEDGE_DB"]).resolve() if os.environ.get("SENTINEL_KNOWLEDGE_DB") else None)
    model_request_timeout_s: int = field(default_factory=lambda: int(os.environ.get("SENTINEL_MODEL_TIMEOUT_S", "120")))

    tool_timeout_s: int = field(default_factory=lambda: int(os.environ.get("SENTINEL_TOOL_TIMEOUT_S", "180")))
    max_output_bytes: int = field(default_factory=lambda: int(os.environ.get("SENTINEL_MAX_OUTPUT_BYTES", str(5 * 1024 * 1024))))
    max_iterations_default: int = field(default_factory=lambda: int(os.environ.get("SENTINEL_MAX_ITERATIONS", "40")))
    max_concurrent_tasks: int = field(default_factory=lambda: int(os.environ.get("SENTINEL_MAX_CONCURRENT_TASKS", "1")))

    require_approval_for_intrusive: bool = field(default_factory=lambda: _bool("SENTINEL_REQUIRE_APPROVAL", True))
    allow_network_lookups: bool = field(default_factory=lambda: _bool("SENTINEL_ALLOW_NETWORK_LOOKUPS", False))


def get_settings() -> Settings:
    data_dir = user_data_dir()
    db_path = Path(_env_path("SENTINEL_DB_PATH") or str(data_dir / "sentinel.db"))
    evidence_dir = Path(_env_path("SENTINEL_EVIDENCE_DIR") or str(data_dir / "evidence"))
    reports_dir = Path(_env_path("SENTINEL_REPORTS_DIR") or str(data_dir / "reports"))
    source_knowledge = Path(__file__).resolve().parent.parent / "knowledge"
    default_knowledge = source_knowledge if source_knowledge.is_dir() else data_dir / "knowledge"
    knowledge_dir = Path(_env_path("SENTINEL_KNOWLEDGE_DIR") or str(default_knowledge)).resolve()

    data_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    return Settings(
        data_dir=data_dir,
        db_path=db_path,
        evidence_dir=evidence_dir,
        reports_dir=reports_dir,
        knowledge_dir=knowledge_dir,
    )
