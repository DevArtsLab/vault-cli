import binascii
import contextlib
import os
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path

from vault.workspace import WorkspaceConfig


class KeychainError(Exception):
    pass


def get_keychain_password(service: str, account: str) -> str:
    cmd = ["security", "find-generic-password", "-s", service, "-a", account, "-w"]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise KeychainError(f"Keychain entry not found for {service}/{account}")
    val = proc.stdout.rstrip("\r\n")

    if re.fullmatch(r"^[0-9a-fA-F]+$", val) and len(val) % 2 == 0:
        gcmd = ["security", "find-generic-password", "-s", service, "-a", account, "-g"]
        gproc = subprocess.run(gcmd, text=True, capture_output=True, check=False)
        if "password: 0x" in (gproc.stderr or "") or "password: 0x" in (gproc.stdout or ""):
            with contextlib.suppress(Exception):
                val = binascii.unhexlify(val).decode("utf-8", "surrogateescape")
    return val


def set_keychain_password(
    service: str, account: str, value: str, comment: str = "vault key"
) -> None:
    cmd = [
        "security",
        "add-generic-password",
        "-s",
        service,
        "-a",
        account,
        "-w",
        value,
        "-j",
        comment,
        "-U",
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise KeychainError(f"Failed to store password in keychain: {proc.stderr.strip()}")


def read_op_reference(ref: str) -> str:
    parts = ref[len("op://") :].split("/")
    if len(parts) < 3 or any(not part for part in parts[:3]):
        raise ValueError(f"Malformed 1Password ref: {ref}")

    proc = subprocess.run(["op", "read", ref], text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"1Password CLI could not read ref: {ref}")
    return proc.stdout.rstrip("\r\n")


def resolve_ref(
    ref: str, ws: WorkspaceConfig | None = None, tpl_path: str = "", key_name: str = ""
) -> str:
    if ref.startswith("keychain://"):
        rest = ref[len("keychain://") :]
        if "/" not in rest:
            raise ValueError(f"Malformed keychain ref: {ref}")
        service, account = rest.split("/", 1)
        if not service or not account:
            raise ValueError(f"Malformed keychain ref: {ref}")
        val = get_keychain_password(service, account)
        if ws and ws.vault_db.is_file():
            with contextlib.suppress(Exception):
                log_audit(ws.vault_db, tpl_path, key_name, ref)
        return val
    elif ref.startswith("op://"):
        if not shutil.which("op"):
            raise RuntimeError(f"1Password CLI 'op' not installed for ref: {ref}")
        val = read_op_reference(ref)
        if ws and ws.vault_db.is_file():
            with contextlib.suppress(Exception):
                log_audit(ws.vault_db, tpl_path, key_name, ref)
        return val
    return ref


def log_audit(db_path: Path, tpl: str, key: str, ref: str) -> None:
    actor = os.environ.get("USER", "")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO audit_log(actor, tpl, key, ref) VALUES (?, ?, ?, ?)",
            (actor, tpl, key, ref),
        )


def parse_env_file(tpl_path: Path, ws: WorkspaceConfig | None = None) -> dict[str, str]:
    resolved_env: dict[str, str] = {}
    lines = tpl_path.read_text(encoding="utf-8").splitlines()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, ref = line.split("=", 1)
            k = k.strip()
            ref = ref.strip()
            resolved_env[k] = resolve_ref(ref, ws=ws, tpl_path=str(tpl_path), key_name=k)
    return resolved_env
