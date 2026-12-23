import base64
import os
import shutil
import stat
import subprocess
from types import SimpleNamespace

import pytest

from vault.gitcrypt import (
    GitCryptKeyError,
    gitcrypt_service,
    list_keys,
    load_key,
    store_key,
    unlock_repo,
    validate_gitcrypt_key,
)


def completed(cmd, stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)


def key_field(field_id, value):
    return field_id.to_bytes(4, "big") + len(value).to_bytes(4, "big") + value


def valid_key_entry(fields=None):
    if fields is None:
        fields = [
            key_field(1, (0).to_bytes(4, "big")),
            key_field(3, b"a" * 32),
            key_field(5, b"h" * 64),
        ]
    return b"".join(fields) + (0).to_bytes(4, "big")


def valid_gitcrypt_key(header_fields=b"", entries=None):
    if entries is None:
        entries = [valid_key_entry()]
    return b"".join(
        [
            b"\0GITCRYPTKEY",
            (2).to_bytes(4, "big"),
            header_fields,
            (0).to_bytes(4, "big"),
            *entries,
        ]
    )


def test_validator_accepts_unknown_noncritical_fields():
    content = valid_gitcrypt_key(
        header_fields=key_field(2, b"ignored-header"),
        entries=[
            valid_key_entry(
                [
                    key_field(1, (0).to_bytes(4, "big")),
                    key_field(2, b"ignored-entry"),
                    key_field(3, b"a" * 32),
                    key_field(5, b"h" * 64),
                ]
            )
        ],
    )

    validate_gitcrypt_key(content)


@pytest.mark.parametrize("key_name", [b"", b"default", b"bad/name", b"x" * 129])
def test_validator_rejects_invalid_key_names(key_name):
    content = valid_gitcrypt_key(header_fields=key_field(1, key_name))

    with pytest.raises(GitCryptKeyError, match="key name"):
        validate_gitcrypt_key(content)


def test_validator_rejects_missing_required_key_material():
    entry = valid_key_entry(
        [
            key_field(1, (0).to_bytes(4, "big")),
            key_field(3, b"a" * 32),
        ]
    )

    with pytest.raises(GitCryptKeyError, match="Incomplete"):
        validate_gitcrypt_key(valid_gitcrypt_key(entries=[entry]))


def test_validator_rejects_wrong_required_key_material_length():
    entry = valid_key_entry(
        [
            key_field(1, (0).to_bytes(4, "big")),
            key_field(3, b"a" * 31),
            key_field(5, b"h" * 64),
        ]
    )

    with pytest.raises(GitCryptKeyError, match="Malformed"):
        validate_gitcrypt_key(valid_gitcrypt_key(entries=[entry]))


def test_validator_rejects_duplicate_entry_versions():
    with pytest.raises(GitCryptKeyError, match="Duplicate"):
        validate_gitcrypt_key(valid_gitcrypt_key(entries=[valid_key_entry(), valid_key_entry()]))


def test_store_key_uses_exact_keychain_service_and_account(monkeypatch, tmp_path):
    content = valid_gitcrypt_key()
    key_file = tmp_path / "repo.git-crypt.key"
    key_file.write_bytes(content)
    calls = []

    def fake_set(service, account, value, comment=""):
        calls.append((service, account, value, comment))

    monkeypatch.setattr("vault.gitcrypt.set_keychain_password", fake_set)
    ws = SimpleNamespace(vault_org="testorg")

    store_key("repo", key_file, ws=ws)

    assert calls == [
        (
            "testorg-git-crypt",
            "repo.git-crypt.key",
            base64.b64encode(content).decode("ascii"),
            "vault git-crypt key",
        )
    ]


def test_invalid_import_fails_before_replacing_keychain_entry(monkeypatch, tmp_path):
    key_file = tmp_path / "repo.git-crypt.key.encrypted"
    key_file.write_bytes(b"encrypted-backup-not-an-exported-key")
    calls = []
    monkeypatch.setattr(
        "vault.gitcrypt.set_keychain_password",
        lambda *args, **kwargs: calls.append((args, kwargs)),
    )

    with pytest.raises(GitCryptKeyError, match="exported git-crypt key"):
        store_key("repo", key_file, ws=SimpleNamespace(vault_org="testorg"))

    assert calls == []


def test_load_key_decodes_and_writes_with_private_permissions(monkeypatch, tmp_path):
    content = valid_gitcrypt_key()
    encoded = base64.b64encode(content).decode("ascii")
    monkeypatch.setattr("vault.gitcrypt.get_keychain_password", lambda _service, _account: encoded)
    out_file = tmp_path / "out.key"
    source_modes = []
    real_replace = os.replace

    def checked_replace(source, destination):
        source_modes.append(stat.S_IMODE(os.stat(source).st_mode))
        return real_replace(source, destination)

    monkeypatch.setattr("vault.gitcrypt.os.replace", checked_replace)

    load_key("repo", out_file, ws=SimpleNamespace(vault_org="testorg"))

    assert out_file.read_bytes() == content
    assert source_modes == [0o600]
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600


def test_load_key_rejects_invalid_stored_key(monkeypatch, tmp_path):
    encoded = base64.b64encode(b"not-a-key").decode("ascii")
    monkeypatch.setattr("vault.gitcrypt.get_keychain_password", lambda _service, _account: encoded)

    with pytest.raises(GitCryptKeyError):
        load_key("repo", tmp_path / "out.key", ws=SimpleNamespace(vault_org="testorg"))

    assert not (tmp_path / "out.key").exists()


def test_unlock_repo_accepts_checkout_with_git_pointer_file(monkeypatch, tmp_path):
    if not shutil.which("git"):
        pytest.skip("git is required for a real gitfile checkout")
    source_dir = tmp_path / "source"
    repo_dir = tmp_path / "checkout"
    subprocess.run(["git", "init", "-q", str(source_dir)], check=True)
    subprocess.run(
        [
            "git",
            "clone",
            "-q",
            "--separate-git-dir",
            str(tmp_path / "metadata"),
            str(source_dir),
            str(repo_dir),
        ],
        check=True,
    )
    assert (repo_dir / ".git").is_file()

    encoded = base64.b64encode(valid_gitcrypt_key()).decode("ascii")
    monkeypatch.setattr("vault.gitcrypt.get_keychain_password", lambda _service, _account: encoded)
    commands = []
    real_run = subprocess.run

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        if cmd[3] == "rev-parse":
            return real_run(cmd, **kwargs)
        return completed(cmd)

    monkeypatch.setattr("vault.gitcrypt.subprocess.run", fake_run)

    unlock_repo("repo", repo_dir, ws=SimpleNamespace(vault_org="testorg"))

    assert commands[0][:4] == ["git", "-C", str(repo_dir), "rev-parse"]
    assert any(cmd[3:4] == ["crypt"] for cmd in commands)


def test_unlock_repo_rejects_non_worktree_before_unlock(monkeypatch, tmp_path):
    content = valid_gitcrypt_key()
    encoded = base64.b64encode(content).decode("ascii")
    monkeypatch.setattr("vault.gitcrypt.get_keychain_password", lambda _service, _account: encoded)
    commands = []

    def fake_run(cmd, **_kwargs):
        commands.append(cmd)
        return completed(cmd, returncode=128, stderr="not a git repository")

    monkeypatch.setattr("vault.gitcrypt.subprocess.run", fake_run)

    with pytest.raises(ValueError, match="Not a git repo"):
        unlock_repo("repo", tmp_path, ws=SimpleNamespace(vault_org="testorg"))

    assert len(commands) == 1
    assert commands[0][3] == "rev-parse"


def test_list_keys_filters_exact_service(monkeypatch):
    stdout = "\n".join(
        [
            'class: "genp"',
            '    "acct"<blob>="one.git-crypt.key"',
            '    "svce"<blob>="testorg-git-crypt"',
            'class: "genp"',
            '    "acct"<blob>="other.git-crypt.key"',
            '    "svce"<blob>="other-git-crypt"',
        ]
    )
    monkeypatch.setattr(
        "vault.gitcrypt.subprocess.run",
        lambda cmd, **_kwargs: completed(cmd, stdout=stdout),
    )

    assert list_keys(ws=SimpleNamespace(vault_org="testorg")) == ["one.git-crypt.key"]


def test_gitcrypt_service_uses_workspace_org():
    assert gitcrypt_service(SimpleNamespace(vault_org="testorg")) == "testorg-git-crypt"
