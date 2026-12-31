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


_ARG_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _is_safe_arg(value: str) -> bool:
    return bool(value) and not value.startswith("-") and not _ARG_CONTROL_CHARS.search(value)


def _checked_arg(value: str, what: str) -> str:
    if not _is_safe_arg(value):
        raise ValueError(f"Unsafe {what} for CLI use: {value!r}")
    return value


def get_keychain_password(service: str, account: str) -> str:
    service = _checked_arg(service, "keychain service")
    account = _checked_arg(account, "keychain account")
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


def _run_security_password_prompt(cmd: list[str], value: str, timeout: float = 10.0) -> None:
    if any(char in value for char in "\x00\r\n"):
        raise ValueError("Keychain values written through standard input must be single-line text")

    try:
        proc = subprocess.run(
            cmd,
            input=f"{value}\n{value}\n",
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise KeychainError("Timed out writing password to keychain") from exc

    if proc.returncode != 0:
        raise KeychainError("Failed to store password in keychain")


def set_keychain_password(
    service: str, account: str, value: str, comment: str = "vault key"
) -> None:
    service = _checked_arg(service, "keychain service")
    account = _checked_arg(account, "keychain account")
    cmd = [
        "security",
        "add-generic-password",
        "-s",
        service,
        "-a",
        account,
        "-j",
        comment,
        "-U",
        "-w",
    ]
    _run_security_password_prompt(cmd, value)


def read_op_reference(ref: str) -> str:
    parts = ref[len("op://") :].split("/")
    if len(parts) < 3:
        raise ValueError(f"Malformed 1Password ref: {ref}")
    try:
        safe_parts = [_checked_arg(part, "1Password ref segment") for part in parts]
    except ValueError as exc:
        raise ValueError(f"Malformed 1Password ref: {ref}") from exc
    safe_ref = "op://" + "/".join(safe_parts)

    proc = subprocess.run(["op", "read", safe_ref], text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"1Password CLI could not read ref: {safe_ref}")
    return proc.stdout.rstrip("\r\n")


def resolve_ref(
    ref: str, ws: WorkspaceConfig | None = None, tpl_path: str = "", key_name: str = ""
) -> str:
    for token in ("__ORG_NAME__", "__LAB_NAME__"):
        if token in ref:
            if ws is None or not ws.vault_org:
                raise ValueError(f"ref uses {token} but no workspace is configured: {ref}")
            ref = ref.replace(token, ws.vault_org)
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


def _decode_double_quoted(value: str) -> str:
    escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "$": "$"}
    decoded: list[str] = []
    index = 0
    while index < len(value):
        if value[index] == "\\" and index + 1 < len(value):
            escaped = value[index + 1]
            decoded.append(escapes.get(escaped, "\\" + escaped))
            index += 2
        else:
            decoded.append(value[index])
            index += 1
    return "".join(decoded)


def parse_env_value(raw_value: str) -> str:
    value = raw_value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        inner = value[1:-1]
        if value[0] == "'":
            return inner
        return _decode_double_quoted(inner)
    return value


def parse_env_assignment(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "=" not in stripped:
        return None
    key, raw_value = stripped.split("=", 1)
    key = key.strip()
    if not key:
        return None
    return key, parse_env_value(raw_value)


def parse_env_file(tpl_path: Path, ws: WorkspaceConfig | None = None) -> dict[str, str]:
    resolved_env: dict[str, str] = {}
    lines = tpl_path.read_text(encoding="utf-8").splitlines()
    for line in lines:
        assignment = parse_env_assignment(line)
        if assignment:
            key, ref = assignment
            resolved_env[key] = resolve_ref(ref, ws=ws, tpl_path=str(tpl_path), key_name=key)
    return resolved_env
