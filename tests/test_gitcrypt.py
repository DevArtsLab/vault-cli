import base64
import stat
import subprocess
from types import SimpleNamespace

from vault.gitcrypt import gitcrypt_service, list_keys, load_key, store_key


def completed(cmd, stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)


def test_store_key_uses_exact_keychain_service_and_account(monkeypatch, tmp_path):
    key_file = tmp_path / "repo.git-crypt.key"
    key_file.write_bytes(b"git-crypt-key-bytes")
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
            base64.b64encode(b"git-crypt-key-bytes").decode("ascii"),
            "vault git-crypt key",
        )
    ]


def test_load_key_decodes_and_restricts_permissions(monkeypatch, tmp_path):
    encoded = base64.b64encode(b"git-crypt-key-bytes").decode("ascii")
    monkeypatch.setattr("vault.gitcrypt.get_keychain_password", lambda _service, _account: encoded)
    out_file = tmp_path / "out.key"

    load_key("repo", out_file, ws=SimpleNamespace(vault_org="testorg"))

    assert out_file.read_bytes() == b"git-crypt-key-bytes"
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600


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
