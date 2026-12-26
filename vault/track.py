import base64
import hashlib
import hmac
import secrets
import sqlite3
from pathlib import Path

from vault.env import (
    KeychainError,
    get_keychain_password,
    parse_env_assignment,
    set_keychain_password,
)
from vault.workspace import WorkspaceConfig

TRACKING_HMAC_ACCOUNT = "value-hmac-key"


def tracking_hmac_service(ws: WorkspaceConfig) -> str:
    return f"{ws.vault_org}-tracking"


def get_tracking_hmac_key(ws: WorkspaceConfig) -> bytes:
    service = tracking_hmac_service(ws)
    try:
        encoded = get_keychain_password(service, TRACKING_HMAC_ACCOUNT)
    except KeychainError:
        encoded = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        set_keychain_password(
            service,
            TRACKING_HMAC_ACCOUNT,
            encoded,
            comment="vault tracking HMAC key",
        )

    try:
        key = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError(
            f"Invalid tracking HMAC key in Keychain: {service}/{TRACKING_HMAC_ACCOUNT}"
        ) from exc
    if len(key) < 32:
        raise RuntimeError(
            f"Tracking HMAC key too short in Keychain: {service}/{TRACKING_HMAC_ACCOUNT}"
        )
    return key


def value_digest(value: str, key: bytes) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def _secret_refs_needs_migration(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='secret_refs'"
    ).fetchone()
    if not row:
        return False
    normalized = "".join(row[0].split()).lower()
    return "unique(env_id,key,ref)" not in normalized


def _migrate_secret_refs(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        conn.executescript("""
            BEGIN;
            CREATE TABLE secret_refs_migrated(
                id INTEGER PRIMARY KEY,
                env_id INT REFERENCES envs,
                key TEXT,
                ref TEXT,
                UNIQUE(env_id, key, ref)
            );
            INSERT INTO secret_refs_migrated(id, env_id, key, ref)
                SELECT id, env_id, key, ref FROM secret_refs;
            DROP TABLE secret_refs;
            ALTER TABLE secret_refs_migrated RENAME TO secret_refs;
            COMMIT;
            """)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        if _secret_refs_needs_migration(conn):
            _migrate_secret_refs(conn)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY, slug TEXT UNIQUE);
            CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, org_id INT REFERENCES orgs, slug TEXT, UNIQUE(org_id, slug));
            CREATE TABLE IF NOT EXISTS envs(id INTEGER PRIMARY KEY, project_id INT REFERENCES projects, slug TEXT, UNIQUE(project_id, slug));
            CREATE TABLE IF NOT EXISTS secret_refs(id INTEGER PRIMARY KEY, env_id INT REFERENCES envs, key TEXT, ref TEXT, UNIQUE(env_id, key, ref));
            CREATE TABLE IF NOT EXISTS secret_versions(id INTEGER PRIMARY KEY, ref_id INT REFERENCES secret_refs, value_sha256 TEXT, seen_at TEXT DEFAULT (datetime('now')));
            CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, at TEXT DEFAULT (datetime('now')), actor TEXT, tpl TEXT, key TEXT, ref TEXT);
            CREATE INDEX IF NOT EXISTS ix_ver ON secret_versions(ref_id, seen_at);
            """)


def tracked_env_slug(file_path: Path) -> str:
    if file_path.name == ".env.local":
        return "local"
    if file_path.name.endswith(".env.tpl"):
        return file_path.name[: -len(".env.tpl")] or "default"
    return file_path.stem or "default"


def sync_tracking(ws: WorkspaceConfig) -> int:
    init_db(ws.vault_db)
    synced_count = 0
    org = ws.vault_org
    hmac_key = get_tracking_hmac_key(ws)

    with sqlite3.connect(ws.vault_db) as conn:
        cur = conn.cursor()
        cur.execute("INSERT OR IGNORE INTO orgs(slug) VALUES(?)", (org,))
        cur.execute("SELECT id FROM orgs WHERE slug=?", (org,))
        row = cur.fetchone()
        if not row:
            return 0
        org_id = row[0]

        def scan_file(project_slug: str, fpath: Path) -> None:
            nonlocal synced_count
            if not fpath.is_file():
                return
            cur.execute(
                "INSERT OR IGNORE INTO projects(org_id, slug) VALUES(?, ?)",
                (org_id, project_slug),
            )
            cur.execute(
                "SELECT id FROM projects WHERE org_id=? AND slug=?",
                (org_id, project_slug),
            )
            project_id = cur.fetchone()[0]

            env_slug = tracked_env_slug(fpath)
            cur.execute(
                "INSERT OR IGNORE INTO envs(project_id, slug) VALUES(?, ?)",
                (project_id, env_slug),
            )
            cur.execute(
                "SELECT id FROM envs WHERE project_id=? AND slug=?",
                (project_id, env_slug),
            )
            env_id = cur.fetchone()[0]

            for line in fpath.read_text(encoding="utf-8").splitlines():
                assignment = parse_env_assignment(line)
                if not assignment:
                    continue
                key, ref = assignment
                if not ref.startswith("keychain://"):
                    continue

                cur.execute(
                    "INSERT OR IGNORE INTO secret_refs(env_id, key, ref) VALUES(?, ?, ?)",
                    (env_id, key, ref),
                )
                cur.execute(
                    "SELECT id FROM secret_refs WHERE env_id=? AND key=? AND ref=?",
                    (env_id, key, ref),
                )
                ref_id = cur.fetchone()[0]

                rest = ref[len("keychain://") :]
                if "/" not in rest:
                    continue
                svc, acct = rest.split("/", 1)
                try:
                    val = get_keychain_password(svc, acct)
                except (KeychainError, ValueError):
                    continue
                val_hash = value_digest(val, hmac_key)
                cur.execute(
                    "SELECT value_sha256 FROM secret_versions WHERE ref_id=? ORDER BY id DESC LIMIT 1",
                    (ref_id,),
                )
                last_row = cur.fetchone()
                if not last_row or last_row[0] != val_hash:
                    cur.execute(
                        "INSERT INTO secret_versions(ref_id, value_sha256) VALUES(?, ?)",
                        (ref_id, val_hash),
                    )
                synced_count += 1

        store_dir = ws.store_dir
        for entity in ["projects", "orgs", "consultants", "_shared"]:
            entity_dir = store_dir / entity
            if not entity_dir.is_dir():
                continue
            for owner_dir in entity_dir.iterdir():
                if not owner_dir.is_dir():
                    continue
                env_dir = owner_dir / ws.env_sub
                if not env_dir.is_dir():
                    continue
                for file_path in env_dir.glob(".env.local"):
                    scan_file(owner_dir.name, file_path)
                for file_path in env_dir.glob("*.env.tpl"):
                    if entity == "_shared":
                        target_slug = file_path.name[: -len(".env.tpl")]
                    else:
                        target_slug = owner_dir.name
                    scan_file(target_slug, file_path)

    return synced_count


def get_audit_logs(db_path: Path, limit: int = 20) -> list[tuple[str, str, str, str]]:
    if not db_path.is_file():
        return []
    with sqlite3.connect(db_path) as conn:
        cur = conn.cursor()
        cur.execute(
            "SELECT at, actor, key, ref FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return cur.fetchall()
