from pathlib import Path


def test_explicit_data_dir_override_is_used(tmp_path, monkeypatch):
    from sentinel.config import get_settings

    data_dir = tmp_path / "runtime"
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(data_dir))

    settings = get_settings()

    assert settings.data_dir == data_dir.resolve()
    assert settings.db_path == data_dir.resolve() / "sentinel.db"
    assert settings.evidence_dir.is_dir()
    assert settings.reports_dir.is_dir()


def test_user_config_can_be_created_and_edited(tmp_path, monkeypatch):
    from sentinel.config import ensure_user_config

    config_dir = tmp_path / "config"
    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(config_dir))

    path, created = ensure_user_config()
    assert created is True
    assert path == config_dir / ".env"
    assert "OPENROUTER_API_KEY=" in path.read_text(encoding="utf-8")

    path.write_text("OPENROUTER_API_KEY=replaced\n", encoding="utf-8")
    same_path, created_again = ensure_user_config()
    assert created_again is False
    assert same_path == path
    assert path.read_text(encoding="utf-8") == "OPENROUTER_API_KEY=replaced\n"


def test_linux_xdg_paths(monkeypatch, tmp_path):
    import sentinel.config as config

    monkeypatch.delenv("SENTINEL_CONFIG_DIR", raising=False)
    monkeypatch.delenv("SENTINEL_DATA_DIR", raising=False)
    monkeypatch.setattr(config, "_is_windows", lambda: False)
    monkeypatch.setattr(config.sys, "platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))

    assert config.user_config_dir() == Path(tmp_path / "xdg-config" / "sentinel")
    assert config.user_data_dir() == Path(tmp_path / "xdg-data" / "sentinel")
