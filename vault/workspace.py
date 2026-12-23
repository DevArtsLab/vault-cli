import os
from pathlib import Path
from dataclasses import dataclass


@dataclass
class WorkspaceConfig:
    workspace_root: Path
    store_dir: Path
    env_sub: str
    vault_org: str
    vault_config_dir: Path
    vault_db: Path
    backup_dir: Path | None = None


def find_workspace(start_path: Path | None = None) -> WorkspaceConfig | None:
    current = (
        start_path or Path(os.environ.get("WORKSPACE_HOME", Path.cwd()))
    ).resolve()
    while current != current.parent:
        if (current / ".workspace.json").is_file():
            break
        current = current.parent
    else:
        return None

    import json

    try:
        data = json.loads((current / ".workspace.json").read_text(encoding="utf-8"))
    except Exception:
        data = {}

    store_name = data.get("store", "config")
    env_name = data.get("env", "env")
    store_dir = current / store_name

    vault_conf = store_dir / "vault.conf"
    conf_vars: dict[str, str] = {}
    if vault_conf.is_file():
        for line in vault_conf.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                conf_vars[k.strip()] = v.strip().strip("\"'")

    vault_org = conf_vars.get("VAULT_ORG", "devartslab")
    config_dir_str = conf_vars.get("VAULT_CONFIG_DIR", f"~/.config/{vault_org}")
    vault_config_dir = Path(os.path.expanduser(config_dir_str))
    backup_dir_str = conf_vars.get("BACKUP_DIR")
    backup_dir = Path(os.path.expanduser(backup_dir_str)) if backup_dir_str else None
    vault_db = store_dir / "vault.db"

    return WorkspaceConfig(
        workspace_root=current,
        store_dir=store_dir,
        env_sub=env_name,
        vault_org=vault_org,
        vault_config_dir=vault_config_dir,
        vault_db=vault_db,
        backup_dir=backup_dir,
    )
