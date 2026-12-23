import base64
import os
import re
import subprocess
import tempfile
from pathlib import Path
from vault.env import get_keychain_password, set_keychain_password
from vault.workspace import WorkspaceConfig, find_workspace


def gitcrypt_service(ws: WorkspaceConfig | None = None) -> str:
    org = ws.vault_org if ws else "devartslab"
    return f"{org}-git-crypt"


def gitcrypt_account(repo_slug: str) -> str:
    return f"{repo_slug}.git-crypt.key"


def store_key(
    repo_slug: str, key_file: Path, ws: WorkspaceConfig | None = None
) -> None:
    if not key_file.is_file():
        raise FileNotFoundError(f"Key file not found: {key_file}")
    content = key_file.read_bytes()
    encoded = base64.b64encode(content).decode("ascii")
    service = gitcrypt_service(ws)
    account = gitcrypt_account(repo_slug)
    set_keychain_password(service, account, encoded, comment="vault git-crypt key")


def load_key(repo_slug: str, out_file: Path, ws: WorkspaceConfig | None = None) -> None:
    service = gitcrypt_service(ws)
    account = gitcrypt_account(repo_slug)
    encoded = get_keychain_password(service, account)
    decoded = base64.b64decode(encoded.strip())
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(decoded)
    out_file.chmod(0o600)


def unlock_repo(
    repo_slug: str, target_dir: Path, ws: WorkspaceConfig | None = None
) -> None:
    if not (target_dir / ".git").is_dir():
        raise ValueError(f"Not a git repo: {target_dir}")
    service = gitcrypt_service(ws)
    account = gitcrypt_account(repo_slug)
    encoded = get_keychain_password(service, account)
    decoded = base64.b64decode(encoded.strip())

    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(decoded)
        tmp_path = Path(tmp.name)

    try:
        proc = subprocess.run(
            ["git", "-C", str(target_dir), "crypt", "unlock", str(tmp_path)],
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git-crypt unlock failed: {proc.stderr.strip()}")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def list_keys(ws: WorkspaceConfig | None = None) -> list[str]:
    service = gitcrypt_service(ws)
    proc = subprocess.run(
        ["security", "dump-keychain"],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return []

    accounts: set[str] = set()
    current_acct = ""
    current_svce = ""

    for line in proc.stdout.splitlines():
        if line.startswith("keychain:") or line.startswith("class:"):
            if current_svce == service and current_acct:
                accounts.add(current_acct)
            current_acct = ""
            current_svce = ""
        m_acct = re.search(r'"acct"<blob>="([^"]+)"', line)
        if m_acct:
            current_acct = m_acct.group(1)
        m_svce = re.search(r'"svce"<blob>="([^"]+)"', line)
        if m_svce:
            current_svce = m_svce.group(1)

    if current_svce == service and current_acct:
        accounts.add(current_acct)

    return sorted(accounts)
