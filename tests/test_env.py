import sqlite3
import subprocess
from types import SimpleNamespace

import pytest

from vault.env import parse_env_file
from vault.track import init_db


def completed(cmd, stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)


def test_keychain_ref_resolves_with_security_command(monkeypatch, tmp_path):
    calls = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        return completed(cmd, stdout="resolved-secret\n")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=keychain://test-service/test-account\n", encoding="utf-8")

    assert parse_env_file(tpl) == {"API_KEY": "resolved-secret"}
    assert calls[0] == [
        "security",
        "find-generic-password",
        "-s",
        "test-service",
        "-a",
        "test-account",
        "-w",
    ]


def test_op_ref_resolves_with_op_read(monkeypatch, tmp_path):
    calls = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        return completed(cmd, stdout="op-secret\n")

    monkeypatch.setattr("vault.env.shutil.which", lambda _cmd: "/usr/local/bin/op")
    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=op://vault/item/field\n", encoding="utf-8")

    assert parse_env_file(tpl) == {"API_KEY": "op-secret"}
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


def test_resolution_audit_records_ref_without_value(monkeypatch, tmp_path):
    def fake_run(cmd, **_kwargs):
        return completed(cmd, stdout="resolved-secret\n")

    monkeypatch.setattr("vault.env.subprocess.run", fake_run)
    db_path = tmp_path / "vault.db"
    init_db(db_path)
    ws = SimpleNamespace(vault_db=db_path)
    tpl = tmp_path / "secrets.env.tpl"
    tpl.write_text("API_KEY=keychain://test-service/test-account\n", encoding="utf-8")

    assert parse_env_file(tpl, ws=ws) == {"API_KEY": "resolved-secret"}
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT key, ref, tpl FROM audit_log").fetchall()
    assert rows == [("API_KEY", "keychain://test-service/test-account", str(tpl))]
    with sqlite3.connect(db_path) as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE ref LIKE '%resolved-secret%'"
            ).fetchone()[0]
            == 0
        )
