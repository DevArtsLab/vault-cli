import base64
import binascii
import os
import re
import subprocess
import tempfile
from pathlib import Path

from vault.env import get_keychain_password, set_keychain_password
from vault.workspace import WorkspaceConfig

GITCRYPT_KEY_HEADER = b"\0GITCRYPTKEY"
GITCRYPT_FORMAT_VERSION = 2
GITCRYPT_AES_KEY_LEN = 32
GITCRYPT_HMAC_KEY_LEN = 64
GITCRYPT_MAX_FIELD_LEN = 1 << 20


class GitCryptKeyError(ValueError):
    pass


def _read_u32(content: bytes, position: int) -> tuple[int, int]:
    if position + 4 > len(content):
        raise GitCryptKeyError("Truncated git-crypt key file")
    return int.from_bytes(content[position : position + 4], "big"), position + 4


def _read_field_value(content: bytes, position: int) -> tuple[bytes, int]:
    field_len, position = _read_u32(content, position)
    if field_len > GITCRYPT_MAX_FIELD_LEN or position + field_len > len(content):
        raise GitCryptKeyError("Malformed git-crypt key field")
    return content[position : position + field_len], position + field_len


def _validate_key_name(value: bytes) -> None:
    if not value or len(value) > 128:
        raise GitCryptKeyError("Malformed git-crypt key name")
    try:
        key_name = value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise GitCryptKeyError("Malformed git-crypt key name") from exc
    if key_name == "default" or not all(char.isalnum() or char in "-_" for char in key_name):
        raise GitCryptKeyError("Malformed git-crypt key name")


def _validate_header(content: bytes, position: int) -> int:
    seen: set[int] = set()
    while True:
        field_id, position = _read_u32(content, position)
        if field_id == 0:
            return position
        if field_id in seen:
            raise GitCryptKeyError("Duplicate git-crypt key header field")
        seen.add(field_id)
        value, position = _read_field_value(content, position)
        if field_id == 1:
            _validate_key_name(value)
        elif field_id % 2 == 1:
            raise GitCryptKeyError("Unsupported critical git-crypt key header field")


def _validate_entry(content: bytes, position: int) -> tuple[int, int]:
    seen: set[int] = set()
    required_seen: set[int] = set()
    version: int | None = None
    expected_lengths = {1: 4, 3: GITCRYPT_AES_KEY_LEN, 5: GITCRYPT_HMAC_KEY_LEN}

    while True:
        field_id, position = _read_u32(content, position)
        if field_id == 0:
            break
        if field_id in seen:
            raise GitCryptKeyError("Duplicate git-crypt key entry field")
        seen.add(field_id)
        value, position = _read_field_value(content, position)
        expected_len = expected_lengths.get(field_id)
        if expected_len is None:
            if field_id % 2 == 1:
                raise GitCryptKeyError("Unsupported critical git-crypt key entry field")
            continue
        if len(value) != expected_len:
            raise GitCryptKeyError("Malformed git-crypt key entry")
        required_seen.add(field_id)
        if field_id == 1:
            version = int.from_bytes(value, "big")

    if required_seen != {1, 3, 5} or version is None:
        raise GitCryptKeyError("Incomplete git-crypt key entry")
    return position, version


def validate_gitcrypt_key(content: bytes) -> None:
    if len(content) < 16 or not content.startswith(GITCRYPT_KEY_HEADER):
        raise GitCryptKeyError("Not an exported git-crypt key file")
    if int.from_bytes(content[12:16], "big") != GITCRYPT_FORMAT_VERSION:
        raise GitCryptKeyError("Unsupported git-crypt key format version")

    position = _validate_header(content, 16)
    versions: set[int] = set()
    while position < len(content):
        position, version = _validate_entry(content, position)
        if version in versions:
            raise GitCryptKeyError("Duplicate git-crypt key entry version")
        versions.add(version)
    if not versions:
        raise GitCryptKeyError("Exported git-crypt key contains no key entries")


def decode_gitcrypt_key(encoded: str) -> bytes:
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True)
    except binascii.Error as exc:
        raise GitCryptKeyError("Stored git-crypt key is not valid base64") from exc
    validate_gitcrypt_key(decoded)
    return decoded


def write_private_file(out_file: Path, content: bytes) -> None:
    out_file.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{out_file.name}.", dir=out_file.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, out_file)
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise


def gitcrypt_service(ws: WorkspaceConfig | None = None) -> str:
    org = ws.vault_org if ws else "devartslab"
    return f"{org}-git-crypt"


def gitcrypt_account(repo_slug: str) -> str:
    return f"{repo_slug}.git-crypt.key"


def store_key(repo_slug: str, key_file: Path, ws: WorkspaceConfig | None = None) -> None:
    if not key_file.is_file():
        raise FileNotFoundError(f"Key file not found: {key_file}")
    content = key_file.read_bytes()
    validate_gitcrypt_key(content)
    encoded = base64.b64encode(content).decode("ascii")
    service = gitcrypt_service(ws)
    account = gitcrypt_account(repo_slug)
    set_keychain_password(service, account, encoded, comment="vault git-crypt key")


def load_key(repo_slug: str, out_file: Path, ws: WorkspaceConfig | None = None) -> None:
    service = gitcrypt_service(ws)
    account = gitcrypt_account(repo_slug)
    encoded = get_keychain_password(service, account)
    decoded = decode_gitcrypt_key(encoded)
    write_private_file(out_file, decoded)


def assert_git_worktree(target_dir: Path) -> None:
    proc = subprocess.run(
        ["git", "-C", str(target_dir), "rev-parse", "--is-inside-work-tree"],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0 or proc.stdout.strip() != "true":
        raise ValueError(f"Not a git repo: {target_dir}")


def unlock_repo(repo_slug: str, target_dir: Path, ws: WorkspaceConfig | None = None) -> None:
    assert_git_worktree(target_dir)
    service = gitcrypt_service(ws)
    account = gitcrypt_account(repo_slug)
    encoded = get_keychain_password(service, account)
    decoded = decode_gitcrypt_key(encoded)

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
