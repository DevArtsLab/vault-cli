import json
import os
from dataclasses import dataclass
from pathlib import Path


class WorkspaceConfigError(ValueError):
    pass


@dataclass
class WorkspaceConfig:
    workspace_root: Path
    store_dir: Path
    env_sub: str
    vault_org: str
    vault_config_dir: Path
    vault_db: Path
    backup_dir: Path | None = None


def _expand_path(value: str) -> Path:
    return Path(os.path.expanduser(os.path.expandvars(value)))


def _load_workspace_marker(marker_path: Path) -> dict:
    try:
        stat = marker_path.stat()
    except OSError as exc:
        raise WorkspaceConfigError(f"Malformed workspace marker {marker_path}: {exc}") from exc
    if hasattr(os, "getuid") and (
        stat.st_uid != os.getuid() or marker_path.parent.stat().st_uid != os.getuid()
    ):
        raise WorkspaceConfigError(
            f"Untrusted workspace marker {marker_path}: not owned by current user"
        )
    try:
        data = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkspaceConfigError(f"Malformed workspace marker {marker_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise WorkspaceConfigError(f"Malformed workspace marker {marker_path}: expected object")
    return data


def _validate_dir_name(value: object, field: str) -> str:
    separators = {sep for sep in (os.sep, os.altsep) if sep}
    if (
        not isinstance(value, str)
        or not value
        or value in (".", "..")
        or Path(value).is_absolute()
        or any(sep in value for sep in separators)
    ):
        raise WorkspaceConfigError(
            f"Malformed .workspace.json: {field} must be a non-empty directory name"
        )
    return value


def _load_vault_conf(vault_conf: Path) -> dict[str, str]:
    if not vault_conf.is_file():
        raise WorkspaceConfigError(f"Missing required vault config: {vault_conf}")

    try:
        lines = vault_conf.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise WorkspaceConfigError(f"Unreadable vault config {vault_conf}: {exc}") from exc

    conf_vars: dict[str, str] = {}
    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise WorkspaceConfigError(
                f"Malformed vault config {vault_conf}:{line_number}: expected KEY=value"
            )
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            raise WorkspaceConfigError(
                f"Malformed vault config {vault_conf}:{line_number}: empty key"
            )
        conf_vars[key] = value.strip().strip("\"'")
    return conf_vars


def find_workspace(start_path: Path | None = None) -> WorkspaceConfig | None:
    current = (start_path or Path(os.environ.get("WORKSPACE_HOME", Path.cwd()))).resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".workspace.json").is_file():
            workspace_root = candidate
            break
    else:
        return None

    data = _load_workspace_marker(workspace_root / ".workspace.json")
    store_name = _validate_dir_name(data.get("store", "config"), "store")
    env_name = _validate_dir_name(data.get("env", "env"), "env")

    store_dir = workspace_root / store_name
    if workspace_root not in store_dir.resolve().parents:
        raise WorkspaceConfigError(
            "Malformed .workspace.json: store must resolve inside the workspace root"
        )
    vault_conf = store_dir / "vault.conf"
    conf_vars = _load_vault_conf(vault_conf)

    vault_org = conf_vars.get("VAULT_ORG", "").strip()
    if not vault_org:
        raise WorkspaceConfigError(f"Missing VAULT_ORG in required vault config: {vault_conf}")

    config_dir_str = conf_vars.get("VAULT_CONFIG_DIR") or f"~/.config/{vault_org}"
    vault_config_dir = _expand_path(config_dir_str)
    backup_dir_str = conf_vars.get("BACKUP_DIR")
    backup_dir = _expand_path(backup_dir_str) if backup_dir_str else None

    return WorkspaceConfig(
        workspace_root=workspace_root,
        store_dir=store_dir,
        env_sub=env_name,
        vault_org=vault_org,
        vault_config_dir=vault_config_dir,
        vault_db=store_dir / "vault.db",
        backup_dir=backup_dir,
    )
