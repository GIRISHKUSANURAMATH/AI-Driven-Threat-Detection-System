"""Command-line tools for the backend.

    python -m threat_api.cli init-db                      create or upgrade the database schema
    python -m threat_api.cli db-status                    show the database schema status
    python -m threat_api.cli init-secret                  create backend/.env with a new JWT secret
    python -m threat_api.cli create-admin --username NAME create an admin (prompts for a password)
    python -m threat_api.cli model-check                  load and verify the active model
    python -m threat_api.cli quarantine list              list quarantined results files
    python -m threat_api.cli storage status               show the storage state (read only)
    python -m threat_api.cli storage resolve-pending --class X --action block|clear ...
    python -m threat_api.cli storage unblock --class X --confirm-reviewed ...
    python -m threat_api.cli storage resolve-invalid --operator NAME --reason TEXT

All of them use THREAT_API_* variables (or backend/.env) and default to data/app/threat.db.
init-db never deletes data: it only applies migrations that have not run yet.
init-secret never overwrites or edits an existing backend/.env, and never prints the secret.
create-admin has no default password and never accepts a password on the command line.
model-check only reads models/ and reports/: it never changes current.json or any model file.

storage commands that change the state need --operator and --reason, and record an audit
entry in the same transaction (stage B6). db-status and storage status open the
database read-only and change nothing on disk.

Commands that open the database (init-db, db-status, create-admin, quarantine, storage)
take the
database's exclusive process lock first, so they refuse to run while the server (or
another such command) is running. Stop the server first.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import secrets
import sys
from collections.abc import Callable

from pydantic import ValidationError

from . import config
from .config import Settings, load_settings
from .core.errors import AppError
from .core.process_lock import LockHeld, ProcessLock
from .core.security import check_username
from .db.migrate import current_revision, head_revision, sqlite_file, upgrade_to_head
from .db.session import make_engine
from .services import auth as auth_service
from .storage.state import CLASSES as STORAGE_CLASSES

# Replaced in tests. getpass does not echo what is typed.
prompt_password: Callable[[str], str] = getpass.getpass

_SECRET_LINE = re.compile(r"^\s*THREAT_API_JWT_SECRET\s*=\s*\S", re.MULTILINE)

# Every command, and whether it needs the database's exclusive lock (tests check
# that each subcommand is listed here).
COMMAND_LOCKS = {
    "init-db": True,
    "db-status": True,
    "create-admin": True,
    "quarantine": True,
    "storage": True,
    # account administration (stage B8): all open the database under the lock
    "create-user": True,
    "set-role": True,
    "deactivate-user": True,
    "activate-user": True,
    "reset-password": True,
    "list-users": True,
    "init-secret": False,  # writes backend/.env only
    "model-check": False,  # reads model files only
}


def _lock(settings: Settings, purpose: str) -> ProcessLock | None:
    from .storage.layout import lock_path_for

    if sqlite_file(settings.database_url) is None:
        return None
    return ProcessLock(lock_path_for(settings), purpose).acquire()


def _describe(database_url: str) -> str:
    path = sqlite_file(database_url)
    return f"SQLite file {path}" if path is not None else "configured database server"


def _read_revision(settings: Settings) -> str | None:
    path = sqlite_file(settings.database_url)
    if path is None:  # pragma: no cover - SQLite is the only supported target
        engine = make_engine(settings.database_url)
        try:
            return current_revision(engine)
        finally:
            engine.dispose()
    from .db import readonly

    return readonly.revision(path)


def _schema_ready(settings: Settings) -> bool:
    """True if the database exists and is at the latest revision (prints why not)."""
    path = sqlite_file(settings.database_url)
    if path is not None and not path.is_file():
        print("Status: not created yet. Run: python -m threat_api.cli init-db")
        return False
    revision = _read_revision(settings)
    head = head_revision()
    print(f"Schema revision: {revision} (latest: {head})")
    if revision != head:
        print("Status: out of date. Run: python -m threat_api.cli init-db")
        return False
    return True


def init_db() -> int:
    settings = load_settings()
    print(f"Database: {_describe(settings.database_url)}")
    from .storage.migration import MigrationRefused, MigrationVerificationFailed

    lock = _lock(settings, "init-db")
    try:
        upgrade_to_head(settings.database_url)
    except MigrationRefused as exc:
        print(f"Refused, nothing changed: {exc}")
        return 1
    except MigrationVerificationFailed as exc:
        print(f"MIGRATION NOT VERIFIED: {exc}. Writes stay refused (migration pending); "
              "see: python -m threat_api.cli storage status")
        return 1
    finally:
        if lock is not None:
            lock.release()
    revision = _read_revision(settings)
    print(f"Schema revision: {revision} (latest: {head_revision()})")
    print("DATABASE READY")
    return 0


def db_status() -> int:
    settings = load_settings()
    print(f"Database: {_describe(settings.database_url)}")
    path = sqlite_file(settings.database_url)
    if path is not None and not path.is_file():
        print("Status: not created yet. Run: python -m threat_api.cli init-db")
        return 1
    from .db import readonly

    lock = _lock(settings, "db-status")
    try:
        assert path is not None
        with readonly.offline_view(path):  # changes nothing on disk, not even the -shm
            if not _schema_ready(settings):
                return 1
            connection = readonly.connect(path)
            try:
                active = [row[0] for row in connection.execute(
                    "SELECT id FROM detection_runs WHERE status IN ('pending', 'running') "
                    "ORDER BY id")]
            finally:
                connection.close()
            _print_storage(path)
        if active:
            print(f"Active runs (finished by recovery at the next server start): {active}")
    except readonly.SourceChanged as exc:
        print(f"FAIL: {exc}")
        return 1
    finally:
        if lock is not None:
            lock.release()
    print("Status: up to date")
    return 0


def _print_storage(path: object) -> None:
    from pathlib import Path

    from .storage import admission

    status = admission.status(Path(str(path)))
    state = status["state"] or {}
    print(f"SQLite: {status['sqlite_version']} "
          f"({'validated' if status['sqlite_supported'] else 'NOT validated: writes refused'})")
    print(f"Storage state: {state.get('user_version')} valid={state.get('valid')} "
          f"blocked={state.get('blocked')} pending={state.get('pending')}"
          + (f" problem={state.get('problem')}" if state.get("problem") else ""))
    print(f"Writes: {status['writes']}")


STORAGE_ACTIONS = {
    ("resolve-pending", "block"): "pending-to-block",
    ("resolve-pending", "clear"): "pending-clear",
    ("unblock", None): "unblock",
    ("resolve-invalid", None): "resolve-invalid",
}


def storage_command(args: argparse.Namespace) -> int:
    from .storage import operator_actions

    settings = load_settings()
    path = sqlite_file(settings.database_url)
    print(f"Database: {_describe(settings.database_url)}")
    if path is None or not path.is_file():
        print("Status: not created yet. Run: python -m threat_api.cli init-db")
        return 1
    if args.storage_command == "status":
        from .db import readonly
        from .storage import admission
        from .storage.admission import Limits

        lock = _lock(settings, "storage status")
        try:
            with readonly.offline_view(path):  # changes nothing on disk, not even the -shm
                _print_storage(path)
                table = admission.reserve_table(path, Limits(limit=settings.storage_limit_bytes))
            print(f"Main database: {table['page_count']} pages; usage U = {table['usage']} bytes; "
                  f"limit L = {table['limit']} bytes; free disk {table['free_disk']} bytes")
            print("Reserves at this size (bytes; R = worst case, admission = R + follow-up "
                  "+ R_sec for ordinary classes):")
            for name, row in table["classes"].items():
                kind = "security" if row["security"] else "ordinary"
                print(f"  {name:<16} {kind:<8} N={row['N']:<3} S={row['S']:<5} d={row['d']:<3} "
                      f"F={row['F']:<7} R={row['R']:<11} admission={row['admission_bytes']}")
            for name, problem in table["unavailable"].items():
                print(f"  {name:<16} not available: {problem}")
            if table["upload_admission_bytes"] is None:
                print("Upload reserve: not available until the schema is up to date "
                      "(run init-db).")
            else:
                print(f"An upload (T1 with room for T2 and T3) needs "
                      f"{table['upload_admission_bytes']} bytes: admitted while U <= "
                      f"{table['upload_admitted_while_usage_below']} bytes (and the disk has "
                      "room).")
        except readonly.SourceChanged as exc:
            print(f"FAIL: {exc}")
            return 1
        finally:
            if lock is not None:
                lock.release()
        return 0
    action = STORAGE_ACTIONS[(args.storage_command, getattr(args, "action", None))]
    lock = _lock(settings, f"storage {args.storage_command}")
    try:
        result = operator_actions.change(
            path, action=action, class_name=getattr(args, "write_class", None),
            operator=args.operator, reason=args.reason,
            confirm_reviewed=bool(getattr(args, "confirm_reviewed", False)),
            busy_timeout_ms=settings.sqlite_busy_timeout_ms,
            limit=settings.storage_limit_bytes)
    except operator_actions.OperatorRefused as exc:
        print(f"Refused, nothing changed: {exc}")
        return 1
    finally:
        if lock is not None:
            lock.release()
    described = result.describe()
    print(f"Done: {described['previous_state']} -> {described['new_state']} ({action}). "
          "Recorded in the audit log. This records an operator review; it does not "
          "establish that the original write stayed within its reserve.")
    _print_storage(path)
    return 0


def quarantine_list() -> int:
    from .storage.recovery import quarantine_listing

    settings = load_settings()
    path = sqlite_file(settings.database_url)
    if path is None or not path.is_file():
        print("Status: not created yet. Run: python -m threat_api.cli init-db")
        return 1
    lock = _lock(settings, "quarantine list")
    try:
        entries = quarantine_listing(settings)
    finally:
        if lock is not None:
            lock.release()
    if not entries:
        print("Quarantine is empty.")
        return 0
    total = 0
    for entry in entries:
        total += entry["size"]
        if entry["matches_record"] is None:
            status = f"no trustworthy record ({entry['metadata']})"
        elif entry["matches_record"]:
            status = "matches record"
        else:
            status = "DOES NOT MATCH its record"
        if not entry["recognised"]:
            status = "unrecognised name (handle manually)"
        print(f"{entry['name']}  {entry['size']} bytes  sha256 {entry['sha256']}  "
              f"reason {entry['reason']}  quarantined {entry['quarantined_at']}  "
              f"values from {entry['values_from']}  file flush {entry['file_flush']}  "
              f"directory flush {entry['directory_flush']}  "
              f"durability {entry['move_durability']}  [{status}]")
    print(f"{len(entries)} file(s), {total} bytes. The application never deletes them; "
          "review and delete them yourself when you are sure.")
    print("Record files are not signed: values taken from them are checked for structure "
          "and against the file's size and SHA-256, not for authenticity.")
    return 0


def init_secret() -> int:
    env_file = config.ENV_FILE
    if env_file is None:
        print("No settings file location is configured.")
        return 1
    if os.environ.get("THREAT_API_JWT_SECRET", "").strip():
        print("THREAT_API_JWT_SECRET is already set in the environment. Nothing changed.")
        return 0
    if env_file.exists():
        if _SECRET_LINE.search(env_file.read_text(encoding="utf-8")):
            print(f"{env_file} already sets THREAT_API_JWT_SECRET. Nothing changed.")
            return 0
        print(f"{env_file} exists but does not set THREAT_API_JWT_SECRET.")
        print("It was not changed. Add this line to it yourself, with a random value of")
        print("at least 32 characters (for example from: python -c \"import secrets; "
              "print(secrets.token_urlsafe(48))\"):")
        print("  THREAT_API_JWT_SECRET=<random value>")
        return 1
    secret = secrets.token_urlsafe(48)  # 64 characters, 384 bits
    content = (
        "# Local settings for the threat detection API. Never commit this file.\n"
        "# Signing key for access tokens. Changing it signs every user out.\n"
        f"THREAT_API_JWT_SECRET={secret}\n"
    )
    with open(env_file, "x", encoding="utf-8") as handle:  # "x": never overwrite
        handle.write(content)
    print(f"Created {env_file} with a new random JWT secret (the value is not shown).")
    print("SECRET READY")
    return 0


def create_admin(username: str) -> int:
    settings = load_settings()
    print(f"Database: {_describe(settings.database_url)}")
    path = sqlite_file(settings.database_url)
    if path is not None and not path.is_file():
        print("Status: not created yet. Run: python -m threat_api.cli init-db")
        return 1
    lock = _lock(settings, "create-admin")
    try:
        return _create_admin(settings, username)
    finally:
        if lock is not None:
            lock.release()


def _create_admin(settings: Settings, username: str) -> int:
    if not _schema_ready(settings):
        return 1
    try:
        normalized = check_username(username)
    except ValueError as exc:
        print(f"Invalid username: {exc}")
        return 1
    password = prompt_password(f"Password for new admin '{normalized}': ")
    if password != prompt_password("Repeat the password: "):
        print("The passwords do not match. No account was created.")
        return 1
    try:
        user = auth_service.create_user(
                settings,
                username=normalized,
                password=password,
                role="admin",
                must_change_password=False,
                via="cli",
            )
    except auth_service.WeakPassword as exc:
        print("The password does not meet the policy:")
        for problem in exc.problems:
            print(f"  - {problem}")
        print("No account was created.")
        return 1
    except auth_service.UserExists:
        print(f"A user named '{normalized}' already exists. No account was created.")
        return 1
    except AppError as exc:
        print(f"Refused ({exc.code}): {exc.message} No account was created.")
        return 1
    print(f"ADMIN CREATED: {user.username} (id {user.id})")
    return 0


def _account_command(settings: Settings, purpose: str,
                     work: Callable[[Settings], int], *, read_only: bool = False) -> int:
    """``read_only``: the schema check and ``work`` run inside ``readonly.offline_view``,
    so no database file changes (``work`` must only read)."""
    print(f"Database: {_describe(settings.database_url)}")
    path = sqlite_file(settings.database_url)
    if path is not None and not path.is_file():
        print("Status: not created yet. Run: python -m threat_api.cli init-db")
        return 1
    from .db import readonly

    lock = _lock(settings, purpose)
    try:
        if read_only and path is not None:
            with readonly.offline_view(path):
                if not _schema_ready(settings):
                    return 1
                return work(settings)
        if not _schema_ready(settings):
            return 1
        return work(settings)
    except readonly.SourceChanged as exc:
        print(f"FAIL: {exc}")
        return 1
    finally:
        if lock is not None:
            lock.release()


def create_user(username: str, role: str) -> int:
    """Create an account with a temporary password that must be changed at first
    sign-in (prompted twice, never accepted as an argument)."""
    def work(settings: Settings) -> int:
        try:
            normalized = check_username(username)
        except ValueError as exc:
            print(f"Invalid username: {exc}")
            return 1
        password = prompt_password(f"Temporary password for new {role} '{normalized}': ")
        if password != prompt_password("Repeat the password: "):
            print("The passwords do not match. No account was created.")
            return 1
        try:
            user = auth_service.create_user(settings, username=normalized, password=password,
                                            role=role, must_change_password=True, via="cli")
        except auth_service.WeakPassword as exc:
            print("The password does not meet the policy:")
            for problem in exc.problems:
                print(f"  - {problem}")
            print("No account was created.")
            return 1
        except auth_service.UserExists:
            print(f"A user named '{normalized}' already exists. No account was created.")
            return 1
        except AppError as exc:
            print(f"Refused ({exc.code}): {exc.message} No account was created.")
            return 1
        print(f"USER CREATED: {user.username} (id {user.id}, role {user.role}); the password "
              "must be changed at first sign-in")
        return 0
    return _account_command(load_settings(), "create-user", work)


def update_user(username: str, *, role: str | None = None, active: bool | None = None,
                reset_password: bool = False) -> int:
    def work(settings: Settings) -> int:
        temporary = None
        if reset_password:
            temporary = prompt_password(f"New temporary password for '{username}': ")
            if temporary != prompt_password("Repeat the password: "):
                print("The passwords do not match. Nothing was changed.")
                return 1
        try:
            change = auth_service.update_account(settings, username, role=role, active=active,
                                                 temporary_password=temporary)
        except auth_service.UserNotFound:
            print(f"No user named '{username}'. Nothing was changed.")
            return 1
        except auth_service.LastAdmin:
            print("Refused: this would leave no active admin account. Nothing was changed.")
            return 1
        except auth_service.WeakPassword as exc:
            print("The password does not meet the policy:")
            for problem in exc.problems:
                print(f"  - {problem}")
            print("Nothing was changed.")
            return 1
        except (ValueError, AppError) as exc:
            print(f"Refused: {exc} Nothing was changed.")
            return 1
        user = change.user
        if not change.changed:
            print(f"NO CHANGE: {user.username} is already role {user.role}, "
                  f"{'active' if user.is_active else 'inactive'}.")
            return 0
        print(f"USER UPDATED: {user.username} role={user.role} "
              f"active={'yes' if user.is_active else 'no'}; sessions ended: "
              f"{change.sessions_revoked}")
        return 0
    return _account_command(load_settings(), "update-user", work)


def list_users() -> int:
    def work(settings: Settings) -> int:
        rows = auth_service.list_accounts(settings)
        print(f"{'id':>4}  {'username':<32} {'role':<8} {'active':<6} {'must change':<11} "
              "last sign-in")
        for u in rows:
            last = u.last_login_at.isoformat(timespec="seconds") if u.last_login_at else "-"
            print(f"{u.id:>4}  {u.username:<32} {u.role:<8} {'yes' if u.is_active else 'no':<6} "
                  f"{'yes' if u.must_change_password else 'no':<11} {last}")
        print(f"{len(rows)} account(s)")
        return 0
    return _account_command(load_settings(), "list-users", work, read_only=True)


def model_check() -> int:
    """Load the active model exactly as the server does at start-up, and report."""
    from .inference.provider import PROBLEMS, load_active_model

    settings = load_settings()
    print("Loading the active model (this can take a while)...")
    provider = load_active_model(settings.models_dir)
    for check in provider.checks:
        print(f"  [{'PASS' if check.passed else 'FAIL'}] {check.name}: {check.detail}")
    info = provider.info
    if info is None:
        print(f"MODEL UNAVAILABLE: {provider.problem} - {PROBLEMS.get(provider.problem or '', '')}")
        return 1
    print(f"Version: {info.version} ({info.selected_model})")
    print(f"Attack threshold: {info.attack_threshold:.7f}")
    print(f"Classes: {', '.join(info.class_names)}")
    print(f"Loaded and verified in {info.load_seconds:.1f} s")
    provider.close()
    print("MODEL READY")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m threat_api.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="create or upgrade the database schema")
    sub.add_parser("db-status", help="show the database schema status")
    sub.add_parser("init-secret", help="create backend/.env with a new random JWT secret")
    admin = sub.add_parser("create-admin", help="create an admin account (prompts for password)")
    admin.add_argument("--username", required=True)
    sub.add_parser("model-check", help="load and verify the active model (read only)")
    cu = sub.add_parser("create-user", help="create an account with a temporary password")
    cu.add_argument("--username", required=True)
    cu.add_argument("--role", required=True, choices=["viewer", "analyst", "admin"])
    sr = sub.add_parser("set-role", help="change an account's role")
    sr.add_argument("--username", required=True)
    sr.add_argument("--role", required=True, choices=["viewer", "analyst", "admin"])
    for name, text in (("deactivate-user", "stop an account from signing in (ends its "
                        "sessions)"), ("activate-user", "allow a deactivated account again"),
                       ("reset-password", "set a temporary password (ends its sessions; "
                        "must be changed at next sign-in)")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--username", required=True)
    sub.add_parser("list-users", help="list accounts (read only)")
    quarantine = sub.add_parser("quarantine", help="quarantined results files")
    quarantine.add_argument("action", choices=["list"])
    storage = sub.add_parser("storage", help="storage state: status and operator recovery")
    storage_sub = storage.add_subparsers(dest="storage_command", required=True)
    storage_sub.add_parser("status", help="show the storage state (read only)")

    def operator_args(command: argparse.ArgumentParser, *, with_class: bool) -> None:
        if with_class:
            command.add_argument("--class", dest="write_class", required=True,
                                 choices=[c.name for c in STORAGE_CLASSES])
        command.add_argument("--operator", required=True, help="who is doing this")
        command.add_argument("--reason", required=True, help="why (kept in the audit log)")

    resolve = storage_sub.add_parser("resolve-pending",
                                     help="resolve a pending class: block it, or clear it")
    operator_args(resolve, with_class=True)
    resolve.add_argument("--action", required=True, choices=["block", "clear"])
    resolve.add_argument("--confirm-reviewed", action="store_true",
                         help="required with --action clear")
    unblock = storage_sub.add_parser("unblock", help="unblock one class")
    operator_args(unblock, with_class=True)
    unblock.add_argument("--confirm-reviewed", action="store_true", required=False)
    invalid = storage_sub.add_parser("resolve-invalid",
                                     help="replace an invalid state with every class blocked")
    operator_args(invalid, with_class=False)
    args = parser.parse_args(argv)
    try:
        if args.command == "init-db":
            return init_db()
        if args.command == "db-status":
            return db_status()
        if args.command == "init-secret":
            return init_secret()
        if args.command == "model-check":
            return model_check()
        if args.command == "quarantine":
            return quarantine_list()
        if args.command == "storage":
            return storage_command(args)
        if args.command == "create-user":
            return create_user(args.username, args.role)
        if args.command == "set-role":
            return update_user(args.username, role=args.role)
        if args.command == "deactivate-user":
            return update_user(args.username, active=False)
        if args.command == "activate-user":
            return update_user(args.username, active=True)
        if args.command == "reset-password":
            return update_user(args.username, reset_password=True)
        if args.command == "list-users":
            return list_users()
        return create_admin(args.username)
    except LockHeld as exc:
        print(f"Refused: {exc}")
        return 3
    except ValidationError as exc:
        from .run import settings_problems

        print("Invalid settings:")
        for line in settings_problems(exc):
            print(f"  {line}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
