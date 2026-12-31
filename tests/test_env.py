import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from vault.env import (
    KeychainError,
    _run_security_password_prompt,
    get_keychain_password,
    parse_env_file,
    set_keychain_password,
)
from vault.track import init_db


def completed(cmd, stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)


def test_keychain_ref_resolves_with_security_command(monkeypatch, tmp_path):
    calls = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        return completed(cmd, stdout="example-resolved-value\n")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=keychain://test-service/test-account\n", encoding="utf-8")

    assert parse_env_file(tpl) == {"API_KEY": "example-resolved-value"}
    assert calls[0] == [
        "security",
        "find-generic-password",
        "-s",
        "test-service",
        "-a",
        "test-account",
        "-w",
    ]


@pytest.mark.parametrize("quote", ["'", '"'])
def test_quoted_keychain_refs_resolve(monkeypatch, tmp_path, quote):
    def fake_run(cmd, **_kwargs):
        return completed(cmd, stdout="example-resolved-value\n")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text(
        f"API_KEY={quote}keychain://test-service/test-account{quote}\n",
        encoding="utf-8",
    )

    assert parse_env_file(tpl) == {"API_KEY": "example-resolved-value"}


def test_op_ref_resolves_with_op_read(monkeypatch, tmp_path):
    calls = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        return completed(cmd, stdout="example-op-value\n")

    monkeypatch.setattr("vault.env.shutil.which", lambda _cmd: "/usr/local/bin/op")
    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=op://vault/item/field\n", encoding="utf-8")

    assert parse_env_file(tpl) == {"API_KEY": "example-op-value"}
    assert calls == [["op", "read", "op://vault/item/field"]]


def test_quoted_op_ref_resolves_with_op_read(monkeypatch, tmp_path):
    calls = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        return completed(cmd, stdout="example-op-value\n")

    monkeypatch.setattr("vault.env.shutil.which", lambda _cmd: "/usr/local/bin/op")
    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    quote = '"'
    tpl.write_text(f"API_KEY={quote}op://vault/item/field{quote}\n", encoding="utf-8")

    assert parse_env_file(tpl) == {"API_KEY": "example-op-value"}
    assert calls == [["op", "read", "op://vault/item/field"]]


def test_op_ref_requires_op_binary(monkeypatch, tmp_path):
    monkeypatch.setattr("vault.env.shutil.which", lambda _cmd: None)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=op://vault/item/field\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="op.*not installed"):
        parse_env_file(tpl)


@pytest.mark.parametrize(
    "ref",
    [
        "keychain://service",
        "keychain:///account",
        "keychain://service/",
        "op://vault/item",
        "op://vault//field",
    ],
)
def test_malformed_secret_refs_fail(monkeypatch, tmp_path, ref):
    monkeypatch.setattr("vault.env.shutil.which", lambda _cmd: "/usr/local/bin/op")
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text(f"API_KEY={ref}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Malformed"):
        parse_env_file(tpl)


@pytest.mark.parametrize(
    "service,account",
    [
        ("-s", "test-account"),
        ("test-service", "-a"),
        ("test\x01service", "test-account"),
        ("test-service", "bad\x7faccount"),
    ],
)
def test_get_keychain_password_rejects_unsafe_args(monkeypatch, service, account):
    def fake_run(cmd, **_kwargs):
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)

    with pytest.raises(ValueError, match="Unsafe"):
        get_keychain_password(service, account)


def test_set_keychain_password_rejects_unsafe_args(monkeypatch):
    def fake_prompt(cmd, value):
        raise AssertionError("security prompt should not run")

    monkeypatch.setattr("vault.env._run_security_password_prompt", fake_prompt)

    with pytest.raises(ValueError, match="Unsafe keychain service"):
        set_keychain_password("-s", "test-account", "example-value")


def test_keychain_ref_rejects_option_like_account(monkeypatch, tmp_path):
    def fake_run(cmd, **_kwargs):
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=keychain://test-service/-w\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Unsafe keychain account"):
        parse_env_file(tpl)


@pytest.mark.parametrize(
    "ref",
    [
        "op://vault/-flag/field",
        "op://vault/item/-f",
        "op://vault/bad\x01item/field",
    ],
)
def test_op_ref_rejects_unsafe_parts(monkeypatch, tmp_path, ref):
    def fake_run(cmd, **_kwargs):
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr("vault.env.shutil.which", lambda _cmd: "/usr/local/bin/op")
    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text(f"API_KEY={ref}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Malformed"):
        parse_env_file(tpl)


def test_resolution_audit_records_ref_without_value(monkeypatch, tmp_path):
    def fake_run(cmd, **_kwargs):
        return completed(cmd, stdout="example-resolved-value\n")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    db_path = tmp_path / "vault.db"
    init_db(db_path)
    ws = SimpleNamespace(vault_db=db_path)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=keychain://test-service/test-account\n", encoding="utf-8")

    assert parse_env_file(tpl, ws=ws) == {"API_KEY": "example-resolved-value"}
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT key, ref, tpl FROM audit_log").fetchall()
    assert rows == [("API_KEY", "keychain://test-service/test-account", str(tpl))]
    with sqlite3.connect(db_path) as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE ref LIKE '%example-resolved-value%'"
            ).fetchone()[0]
            == 0
        )


def test_org_tokens_substitute_workspace_org(monkeypatch, tmp_path):
    calls = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        return completed(cmd, stdout="example-resolved-value\n")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    ws = SimpleNamespace(vault_org="testorg", vault_db=tmp_path / "missing.db")
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text(
        "API_KEY=keychain://__ORG_NAME__-service/__LAB_NAME__-account\n",
        encoding="utf-8",
    )

    assert parse_env_file(tpl, ws=ws) == {"API_KEY": "example-resolved-value"}
    assert calls[0] == [
        "security",
        "find-generic-password",
        "-s",
        "testorg-service",
        "-a",
        "testorg-account",
        "-w",
    ]


@pytest.mark.parametrize("token", ["__ORG_NAME__", "__LAB_NAME__"])
def test_org_tokens_require_workspace(tmp_path, token):
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text(f"API_KEY=keychain://{token}-service/test-account\n", encoding="utf-8")

    with pytest.raises(ValueError, match="no workspace is configured"):
        parse_env_file(tpl)


def test_org_tokens_require_non_empty_workspace_org(tmp_path):
    ws = SimpleNamespace(vault_org="", vault_db=tmp_path / "missing.db")
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=op://__ORG_NAME__/item/field\n", encoding="utf-8")

    with pytest.raises(ValueError, match="no workspace is configured"):
        parse_env_file(tpl, ws=ws)


def test_keychain_write_uses_prompt_without_secret_in_process_arguments(monkeypatch):
    calls = []

    def fake_prompt(cmd, value):
        calls.append((cmd, value))

    monkeypatch.setattr("vault.env._run_security_password_prompt", fake_prompt)
    secret = "example-keychain-value"

    set_keychain_password("test-service", "test-account", secret, comment="test")

    assert calls[0][1] == secret
    assert calls[0][0][-1] == "-w"
    assert all(secret not in argument for argument in calls[0][0])


def prompt_script(tmp_path, exit_code=0):
    script = tmp_path / "prompt-double.py"
    script.write_text(
        rf"""import sys
expected = 'prompt-secret'
sys.stdout.write('password data for new item: ')
sys.stdout.flush()
first = sys.stdin.readline().rstrip('\r\n')
sys.stdout.write('retype password for new item: ')
sys.stdout.flush()
second = sys.stdin.readline().rstrip('\r\n')
raise SystemExit({exit_code} if first == expected and second == expected else 1)
""",
        encoding="utf-8",
    )
    return script


def test_keychain_prompt_writes_secret_to_both_prompts(tmp_path):
    _run_security_password_prompt(
        [sys.executable, str(prompt_script(tmp_path))],
        "prompt-secret",
    )


def test_keychain_prompt_requires_successful_write(tmp_path):
    with pytest.raises(KeychainError, match="Failed to store"):
        _run_security_password_prompt(
            [sys.executable, str(prompt_script(tmp_path, exit_code=1))],
            "prompt-secret",
        )


def test_keychain_prompt_rejects_multiline_values_before_spawning():
    with pytest.raises(ValueError, match="single-line"):
        _run_security_password_prompt(["security"], "first\nsecond")
