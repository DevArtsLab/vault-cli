import base64
import hashlib
import hmac
import sqlite3

from vault.env import KeychainError
from vault.track import TRACKING_HMAC_ACCOUNT, get_tracking_hmac_key, sync_tracking, value_digest
from vault.workspace import WorkspaceConfig


def make_workspace_config(tmp_path):
    store = tmp_path / "config"
    store.mkdir()
    return WorkspaceConfig(
        workspace_root=tmp_path,
        store_dir=store,
        env_sub="env",
        vault_org="testorg",
        vault_config_dir=tmp_path / "vault-config",
        vault_db=store / "vault.db",
    )


def add_shared_template(
    ws, filename="alpha.env.tpl", content="API_KEY=keychain://service/account\n"
):
    env_dir = ws.store_dir / "_shared" / "team" / ws.env_sub
    env_dir.mkdir(parents=True)
    template = env_dir / filename
    template.write_text(content, encoding="utf-8")
    return template


def mock_secret_lookup(monkeypatch, secrets):
    monkeypatch.setattr(
        "vault.track.get_keychain_password",
        lambda service, account: secrets[(service, account)],
    )


def test_tracking_uses_full_shared_template_suffix_and_hmac(monkeypatch, tmp_path):
    ws = make_workspace_config(tmp_path)
    add_shared_template(ws)
    hmac_key = b"k" * 32
    monkeypatch.setattr("vault.track.get_tracking_hmac_key", lambda _ws: hmac_key)
    mock_secret_lookup(monkeypatch, {("service", "account"): "secret-value"})

    assert sync_tracking(ws) == 1

    with sqlite3.connect(ws.vault_db) as conn:
        project_slugs = [row[0] for row in conn.execute("SELECT slug FROM projects")]
        digest = conn.execute("SELECT value_sha256 FROM secret_versions").fetchone()[0]

    assert project_slugs == ["alpha"]
    assert digest == value_digest("secret-value", hmac_key)
    assert digest != hashlib.sha256(b"secret-value").hexdigest()


def test_tracking_hmac_key_is_created_in_exact_keychain_location(monkeypatch, tmp_path):
    ws = make_workspace_config(tmp_path)
    stored = {}

    def missing_key(_service, _account):
        raise KeychainError("missing")

    def store_key(service, account, value, comment=""):
        stored[(service, account)] = (value, comment)

    monkeypatch.setattr("vault.track.get_keychain_password", missing_key)
    monkeypatch.setattr("vault.track.set_keychain_password", store_key)

    key = get_tracking_hmac_key(ws)

    assert len(key) == 32
    assert list(stored) == [("testorg-tracking", TRACKING_HMAC_ACCOUNT)]
    encoded, _comment = stored[("testorg-tracking", TRACKING_HMAC_ACCOUNT)]
    assert base64.b64decode(encoded.encode("ascii"), validate=True) == key


def test_latest_version_uses_insertion_order_for_same_second_ties(monkeypatch, tmp_path):
    ws = make_workspace_config(tmp_path)
    add_shared_template(ws)
    hmac_key = b"k" * 32
    expected_digest = value_digest("secret-value", hmac_key)
    monkeypatch.setattr("vault.track.get_tracking_hmac_key", lambda _ws: hmac_key)
    mock_secret_lookup(monkeypatch, {("service", "account"): "secret-value"})
    sync_tracking(ws)

    with sqlite3.connect(ws.vault_db) as conn:
        ref_id, seen_at = conn.execute("SELECT ref_id, seen_at FROM secret_versions").fetchone()
        conn.execute(
            "INSERT INTO secret_versions(ref_id, value_sha256, seen_at) VALUES(?, ?, ?)",
            (ref_id, "0" * 64, seen_at),
        )

    sync_tracking(ws)

    with sqlite3.connect(ws.vault_db) as conn:
        rows = conn.execute(
            "SELECT value_sha256 FROM secret_versions WHERE ref_id=? ORDER BY id",
            (ref_id,),
        ).fetchall()

    assert len(rows) == 3
    assert rows[-1][0] == expected_digest
    assert hmac.compare_digest(rows[-1][0], expected_digest)
