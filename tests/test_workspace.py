import json

import pytest

from vault.workspace import WorkspaceConfigError, find_workspace


def make_workspace(tmp_path, conf_text="VAULT_ORG=testorg\n"):
    root = tmp_path / "workspace"
    store = root / "config"
    store.mkdir(parents=True)
    (root / ".workspace.json").write_text(
        json.dumps({"store": "config", "env": "env"}), encoding="utf-8"
    )
    (store / "vault.conf").write_text(conf_text, encoding="utf-8")
    return root


def test_find_workspace_requires_and_loads_vault_conf(tmp_path):
    root = make_workspace(
        tmp_path,
        "VAULT_ORG=testorg\nVAULT_CONFIG_DIR=$HOME/.config/testorg\nBACKUP_DIR=~/backups/vault\n",
    )
    nested = root / "projects" / "repo"
    nested.mkdir(parents=True)

    ws = find_workspace(nested)

    assert ws is not None
    assert ws.workspace_root == root
    assert ws.store_dir == root / "config"
    assert ws.env_sub == "env"
    assert ws.vault_org == "testorg"
    assert "$HOME" not in str(ws.vault_config_dir)
    assert "~" not in str(ws.backup_dir)


def test_find_workspace_returns_none_without_marker(tmp_path):
    assert find_workspace(tmp_path) is None


def test_missing_vault_conf_fails_loudly(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / ".workspace.json").write_text('{"store":"config","env":"env"}', encoding="utf-8")

    with pytest.raises(WorkspaceConfigError, match="Missing required vault config"):
        find_workspace(root)


@pytest.mark.parametrize(
    ("conf_text", "match"),
    [
        ("VAULT_CONFIG_DIR=~/x\n", "Missing VAULT_ORG"),
        ("VAULT_ORG=testorg\nnot-an-assignment\n", "expected KEY=value"),
        ("=testorg\n", "empty key"),
    ],
)
def test_malformed_vault_conf_fails_loudly(tmp_path, conf_text, match):
    root = make_workspace(tmp_path, conf_text)

    with pytest.raises(WorkspaceConfigError, match=match):
        find_workspace(root)


def test_malformed_workspace_marker_fails_loudly(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / ".workspace.json").write_text("not json", encoding="utf-8")

    with pytest.raises(WorkspaceConfigError, match="Malformed workspace marker"):
        find_workspace(root)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("store", "../outside"),
        ("store", "/abs/path"),
        ("store", "a/b"),
        ("store", ""),
        ("store", 42),
        ("env", ".."),
        ("env", "a/b"),
        ("env", ""),
        ("env", None),
    ],
)
def test_marker_dir_names_stay_inside_workspace(tmp_path, field, value):
    root = tmp_path / "workspace"
    store = root / "config"
    store.mkdir(parents=True)
    marker = {"store": "config", "env": "env", field: value}
    (root / ".workspace.json").write_text(json.dumps(marker), encoding="utf-8")
    (store / "vault.conf").write_text("VAULT_ORG=testorg\n", encoding="utf-8")

    with pytest.raises(WorkspaceConfigError, match="directory name"):
        find_workspace(root)


def test_marker_store_symlink_escape_rejected(tmp_path):
    root = tmp_path / "workspace"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "vault.conf").write_text("VAULT_ORG=testorg\n", encoding="utf-8")
    (root / "config").symlink_to(outside)
    (root / ".workspace.json").write_text(
        json.dumps({"store": "config", "env": "env"}), encoding="utf-8"
    )

    with pytest.raises(WorkspaceConfigError, match="inside the workspace root"):
        find_workspace(root)
