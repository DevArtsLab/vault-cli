from typer.testing import CliRunner

from vault.cli import app
from vault.workspace import WorkspaceConfigError

runner = CliRunner()


def test_envrun_requires_command(tmp_path):
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=literal\n", encoding="utf-8")

    result = runner.invoke(app, ["envrun", str(tpl)])

    assert result.exit_code == 1
    assert "No command specified" in result.output


def test_envrun_execs_command_with_resolved_environment(monkeypatch, tmp_path):
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=literal\n", encoding="utf-8")
    monkeypatch.setattr("vault.cli.find_workspace", lambda: None)
    captured = {}

    def fake_execvpe(file, args, env):
        captured["file"] = file
        captured["args"] = args
        captured["env"] = env

    monkeypatch.setattr("vault.cli.os.execvpe", fake_execvpe)

    result = runner.invoke(app, ["envrun", str(tpl), "--", "python", "--version"])

    assert result.exit_code == 0
    assert captured["file"] == "python"
    assert captured["args"] == ["python", "--version"]
    assert captured["env"]["API_KEY"] == "literal"


def test_workspace_config_error_is_clean_cli_failure(monkeypatch, tmp_path):
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=literal\n", encoding="utf-8")

    def bad_workspace():
        raise WorkspaceConfigError("bad config")

    monkeypatch.setattr("vault.cli.find_workspace", bad_workspace)

    result = runner.invoke(app, ["envrun", str(tpl), "--", "python", "--version"])

    assert result.exit_code == 1
    assert "Workspace configuration error: bad config" in result.output


def test_track_init_requires_workspace(monkeypatch):
    monkeypatch.setattr("vault.cli.find_workspace", lambda: None)

    result = runner.invoke(app, ["track", "init"])

    assert result.exit_code == 1
    assert "No workspace found" in result.output
