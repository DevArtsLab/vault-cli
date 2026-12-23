import logging
import os
from pathlib import Path

import typer

from vault.crypto import decrypt_file, encrypt_file
from vault.env import parse_env_file
from vault.gitcrypt import list_keys, load_key, store_key, unlock_repo
from vault.track import get_audit_logs, init_db, sync_tracking
from vault.workspace import WorkspaceConfig, WorkspaceConfigError, find_workspace

# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)

app = typer.Typer(
    help="Vault CLI — secure file encryption, Keychain secret runner, and git-crypt management",
    no_args_is_help=True,
)

gitcrypt_app = typer.Typer(
    help="Manage git-crypt symmetric keys in macOS Keychain",
    no_args_is_help=True,
)
track_app = typer.Typer(
    help="Track secret versions and audit resolutions in SQLite",
    no_args_is_help=True,
)

app.add_typer(gitcrypt_app, name="gitcrypt")
app.add_typer(track_app, name="track")


def workspace_or_exit(required: bool = True) -> WorkspaceConfig | None:
    try:
        ws = find_workspace()
    except WorkspaceConfigError as exc:
        typer.echo(f"❌ Workspace configuration error: {exc}", err=True)
        raise typer.Exit(1) from exc
    if required and not ws:
        typer.echo("❌ No workspace found (missing .workspace.json)", err=True)
        raise typer.Exit(1)
    return ws


# --- File Encryption Commands (Backwards Compatible) ---


@app.command()
def encrypt(
    filepath: str = typer.Argument(..., help="File to encrypt"),
    password: str = typer.Option(..., prompt=True, hide_input=True, help="Encryption password"),
):
    """Encrypt a file with a password."""
    try:
        path = Path(filepath)
        if not path.exists():
            typer.echo(f"❌ File not found: {filepath}", err=True)
            raise typer.Exit(1)

        encrypted_path = encrypt_file(str(path), password)
        typer.echo(f"✓ Encrypted: {encrypted_path}")

    except Exception as e:
        typer.echo(f"❌ Encryption failed: {e}", err=True)
        raise typer.Exit(1) from e


@app.command()
def decrypt(
    encrypted_path: str = typer.Argument(..., help="Encrypted file"),
    password: str = typer.Option(..., prompt=True, hide_input=True, help="Decryption password"),
    output: str = typer.Option(
        None, "--output", "-o", help="Output file (default: remove .encrypted)"
    ),
):
    """Decrypt a file with a password."""
    try:
        path = Path(encrypted_path)
        if not path.exists():
            typer.echo(f"❌ File not found: {encrypted_path}", err=True)
            raise typer.Exit(1)

        plaintext = decrypt_file(str(path), password)

        if output is None:
            output = str(path).replace(".encrypted", "")

        with open(output, "wb") as f:
            f.write(plaintext)

        typer.echo(f"✓ Decrypted: {output}")

    except ValueError as e:
        typer.echo(f"❌ {e}", err=True)
        raise typer.Exit(1) from e
    except Exception as e:
        typer.echo(f"❌ Decryption failed: {e}", err=True)
        raise typer.Exit(1) from e


# --- Envrun Command ---


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def envrun(
    ctx: typer.Context,
    tpl_file: str = typer.Argument(..., help="Template or .env file to resolve"),
):
    """Resolve keychain:// and op:// refs in tpl_file and exec command."""
    tpl_path = Path(tpl_file)
    if not tpl_path.is_file():
        typer.echo(f"❌ Template file not found: {tpl_file}", err=True)
        raise typer.Exit(1)

    cmd_args = list(ctx.args)
    if cmd_args and cmd_args[0] == "--":
        cmd_args = cmd_args[1:]

    if not cmd_args:
        typer.echo(
            "❌ No command specified to run. Usage: vault envrun <tpl> -- <cmd...>",
            err=True,
        )
        raise typer.Exit(1)

    ws = workspace_or_exit(required=False)
    try:
        resolved = parse_env_file(tpl_path, ws=ws)
    except Exception as e:
        typer.echo(f"❌ envrun resolution failed: {e}", err=True)
        raise typer.Exit(1) from e

    new_env = os.environ.copy()
    new_env.update(resolved)

    try:
        os.execvpe(cmd_args[0], cmd_args, new_env)
    except FileNotFoundError as e:
        typer.echo(f"❌ Command not found: {cmd_args[0]}", err=True)
        raise typer.Exit(127) from e
    except Exception as e:
        typer.echo(f"❌ Failed to exec command: {e}", err=True)
        raise typer.Exit(1) from e


# --- gitcrypt Subcommands ---


@gitcrypt_app.command("store")
def gitcrypt_store(
    repo_slug: str = typer.Argument(..., help="Repository slug (e.g. devarts-business)"),
    key_file: str = typer.Option(None, "--key-file", "-k", help="Path to .git-crypt.key file"),
):
    """Store git-crypt symmetric key in macOS Keychain."""
    ws = workspace_or_exit()
    if key_file:
        kpath = Path(key_file)
    elif ws:
        kpath = ws.store_dir / "projects" / repo_slug / "secrets" / f"{repo_slug}.git-crypt.key"
    else:
        typer.echo("❌ Key file not specified and workspace config not found", err=True)
        raise typer.Exit(1)

    try:
        store_key(repo_slug, kpath, ws=ws)
        typer.echo(f"✓ Stored {repo_slug}.git-crypt.key in Keychain")
    except Exception as e:
        typer.echo(f"❌ Failed to store key: {e}", err=True)
        raise typer.Exit(1) from e


@gitcrypt_app.command("load")
def gitcrypt_load(
    repo_slug: str = typer.Argument(..., help="Repository slug"),
    out_file: str = typer.Option(None, "--out-file", "-o", help="Path to write .git-crypt.key"),
):
    """Retrieve and decode git-crypt key from macOS Keychain."""
    ws = workspace_or_exit()
    if out_file:
        opath = Path(out_file)
    elif ws:
        opath = ws.store_dir / "projects" / repo_slug / "secrets" / f"{repo_slug}.git-crypt.key"
    else:
        typer.echo("❌ Out file not specified and workspace config not found", err=True)
        raise typer.Exit(1)

    try:
        load_key(repo_slug, opath, ws=ws)
        typer.echo(f"✓ Loaded key to {opath}")
    except Exception as e:
        typer.echo(f"❌ Failed to load key: {e}", err=True)
        raise typer.Exit(1) from e


@gitcrypt_app.command("unlock")
def gitcrypt_unlock(
    repo_slug: str = typer.Argument(..., help="Repository slug"),
    repo_dir: str = typer.Option(None, "--repo-dir", "-d", help="Path to repository"),
):
    """Unlock a git-crypt repository using Keychain key."""
    ws = workspace_or_exit()
    if repo_dir:
        rpath = Path(repo_dir)
    elif ws:
        rpath = ws.workspace_root / repo_slug
    else:
        rpath = Path.cwd()

    try:
        unlock_repo(repo_slug, rpath, ws=ws)
        typer.echo(f"✓ Unlocked {rpath}")
    except Exception as e:
        typer.echo(f"❌ Failed to unlock: {e}", err=True)
        raise typer.Exit(1) from e


@gitcrypt_app.command("list")
def gitcrypt_list():
    """List git-crypt keys stored in Keychain."""
    ws = workspace_or_exit()
    try:
        keys = list_keys(ws=ws)
        for k in keys:
            typer.echo(k)
    except Exception as e:
        typer.echo(f"❌ Failed to list keys: {e}", err=True)
        raise typer.Exit(1) from e


# --- track Subcommands ---


@track_app.command("init")
def track_init():
    """Initialize SQLite tracking database."""
    ws = workspace_or_exit()
    if not ws:
        typer.echo("❌ No workspace found (missing .workspace.json)", err=True)
        raise typer.Exit(1)
    try:
        init_db(ws.vault_db)
        typer.echo(f"✓ Initialized {ws.vault_db}")
    except Exception as e:
        typer.echo(f"❌ Failed to init database: {e}", err=True)
        raise typer.Exit(1) from e


@track_app.command("sync")
def track_sync():
    """Sync secret references and record value-hash changes."""
    ws = workspace_or_exit()
    if not ws:
        typer.echo("❌ No workspace found (missing .workspace.json)", err=True)
        raise typer.Exit(1)
    try:
        count = sync_tracking(ws)
        typer.echo(f"✓ Synced {count} secrets -> {ws.vault_db}")
    except Exception as e:
        typer.echo(f"❌ Failed to sync: {e}", err=True)
        raise typer.Exit(1) from e


@track_app.command("audit")
def track_audit(limit: int = typer.Option(20, "--limit", "-n", help="Number of rows")):
    """View recent secret resolution audit log entries."""
    ws = workspace_or_exit()
    if not ws:
        typer.echo("❌ No workspace found (missing .workspace.json)", err=True)
        raise typer.Exit(1)
    try:
        rows = get_audit_logs(ws.vault_db, limit=limit)
        if not rows:
            typer.echo("No audit records found.")
            return
        typer.echo(f"{'TIMESTAMP':<20} {'ACTOR':<10} {'KEY':<25} {'REF'}")
        typer.echo("-" * 75)
        for at, actor, key, ref in rows:
            typer.echo(f"{at:<20} {actor:<10} {key:<25} {ref}")
    except Exception as e:
        typer.echo(f"❌ Failed to query audit log: {e}", err=True)
        raise typer.Exit(1) from e


if __name__ == "__main__":
    app()
