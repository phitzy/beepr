"""The installed `beepr` command: entry point, config discovery, subcommands."""

import importlib
import subprocess
import sys

from click.testing import CliRunner

from beepr import __version__, cli
from beepr.config import settings


def test_version():
    res = CliRunner().invoke(cli.cli, ["--version"])
    assert res.exit_code == 0 and __version__ in res.output


def test_help_lists_commands():
    res = CliRunner().invoke(cli.cli, ["--help"])
    for cmd in ("lookup", "bulk", "classify", "dashboard", "config"):
        assert cmd in res.output


def test_env_file_precedence(tmp_path, monkeypatch):
    """Real env > BEEPR_ENV_FILE > ./.env (cwd) > per-user file; existing vars never overwritten."""
    for k in settings.API_KEY_VARS:
        monkeypatch.delenv(k, raising=False)
    explicit = tmp_path / "explicit.env"
    explicit.write_text("VT_API_KEY=from-explicit\n")
    work = tmp_path / "case"
    work.mkdir()
    (work / ".env").write_text("VT_API_KEY=from-cwd\nSHODAN_API_KEY=from-cwd\n")
    appdata = tmp_path / "appdata"
    (appdata / "beepr").mkdir(parents=True)
    (appdata / "beepr" / ".env").write_text("SHODAN_API_KEY=from-user\nABUSEIPDB_API_KEY=from-user\n")

    monkeypatch.chdir(work)
    monkeypatch.setenv("BEEPR_ENV_FILE", str(explicit))
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(appdata))
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "from-real-env")
    s = importlib.reload(settings)
    try:
        assert s.get_api_key("VT_API_KEY") == "from-explicit"
        assert s.get_api_key("SHODAN_API_KEY") == "from-cwd"
        assert s.get_api_key("ABUSEIPDB_API_KEY") == "from-real-env"
        assert s.REPORTS_DIR == work / "reports"
    finally:
        monkeypatch.undo()
        importlib.reload(settings)


def test_config_command_never_prints_key_values(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "super-secret-value")
    res = CliRunner().invoke(cli.cli, ["config"])
    assert res.exit_code == 0
    assert "super-secret-value" not in res.output
    assert "VT_API_KEY" in res.output and "set" in res.output


def test_dashboard_command_launches_streamlit(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "call", lambda cmd: calls.append(cmd) or 0)
    res = CliRunner().invoke(cli.cli, ["dashboard", "--port", "8600", "--no-browser"])
    assert res.exit_code == 0, res.output
    cmd = calls[0]
    assert cmd[:4] == [sys.executable, "-m", "streamlit", "run"]
    assert cmd[4].endswith("dashboard.py")
    assert cmd[cmd.index("--server.port") + 1] == "8600"
    assert cmd[cmd.index("--server.address") + 1] == "127.0.0.1"
