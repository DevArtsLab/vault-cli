import hashlib
import sqlite3
from pathlib import Path
from vault.env import get_keychain_password
from vault.workspace import WorkspaceConfig


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY, slug TEXT UNIQUE);
            CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, org_id INT REFERENCES orgs, slug TEXT, UNIQUE(org_id, slug));
            CREATE TABLE IF NOT EXISTS envs(id INTEGER PRIMARY KEY, project_id INT REFERENCES projects, slug TEXT, UNIQUE(project_id, slug));
            CREATE TABLE IF NOT EXISTS secret_refs(id INTEGER PRIMARY KEY, env_id INT REFERENCES envs, key TEXT, ref TEXT, UNIQUE(env_id, key));
            CREATE TABLE IF NOT EXISTS secret_versions(id INTEGER PRIMARY KEY, ref_id INT REFERENCES secret_refs, value_sha256 TEXT, seen_at TEXT DEFAULT (datetime('now')));
            CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, at TEXT DEFAULT (datetime('now')), actor TEXT, tpl TEXT, key TEXT, ref TEXT);
            CREATE INDEX IF NOT EXISTS ix_ver ON secret_versions(ref_id, seen_at);
            """)


def sync_tracking(ws: WorkspaceConfig) -> int:
    init_db(ws.vault_db)
    synced_count = 0
    org = ws.vault_org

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

            cur.execute(
                "INSERT OR IGNORE INTO envs(project_id, slug) VALUES(?, 'default')",
                (project_id,),
            )
            cur.execute(
                "SELECT id FROM envs WHERE project_id=? AND slug='default'",
                (project_id,),
            )
            env_id = cur.fetchone()[0]

            for line in fpath.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, ref = line.split("=", 1)
                k = k.strip()
                ref = ref.strip()
                if not ref.startswith("keychain://"):
                    continue

                cur.execute(
                    "INSERT OR IGNORE INTO secret_refs(env_id, key, ref) VALUES(?, ?, ?)",
                    (env_id, k, ref),
                )
                cur.execute(
                    "SELECT id FROM secret_refs WHERE env_id=? AND key=?",
                    (env_id, k),
                )
                ref_id = cur.fetchone()[0]

                rest = ref[len("keychain://") :]
                if "/" not in rest:
                    continue
                svc, acct = rest.split("/", 1)
                try:
                    val = get_keychain_password(svc, acct)
                    val_hash = hashlib.sha256(val.encode("utf-8")).hexdigest()
                    cur.execute(
                        "SELECT value_sha256 FROM secret_versions WHERE ref_id=? ORDER BY seen_at DESC LIMIT 1",
                        (ref_id,),
                    )
                    last_row = cur.fetchone()
                    if not last_row or last_row[0] != val_hash:
                        cur.execute(
                            "INSERT INTO secret_versions(ref_id, value_sha256) VALUES(?, ?)",
                            (ref_id, val_hash),
                        )
                    synced_count += 1
                except Exception:
                    continue

        store_dir = ws.store_dir
        for entity in ["projects", "orgs", "consultants", "_shared"]:
            entity_dir = store_dir / entity
            if not entity_dir.is_dir():
                continue
            for owner_dir in entity_dir.iterdir():
                if not owner_dir.is_dir():
                    continue
                ed = owner_dir / ws.env_sub
                if not ed.is_dir():
                    continue
                for f in ed.glob(".env.local"):
                    scan_file(owner_dir.name, f)
                for f in ed.glob("*.env.tpl"):
                    target_slug = f.stem if entity == "_shared" else owner_dir.name
                    scan_file(target_slug, f)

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
