"""Stage B6 verification helpers (run with the project's .venv Python on Windows).

    python scripts\\b6_db_tools.py inspect DB [--expect-revision REV] [--expect-state HEX]
    python scripts\\b6_db_tools.py backup DB DEST [--expect-revision REV] [--expect-state HEX]
    python scripts\\b6_db_tools.py manifest-check ROOT MANIFEST
    python scripts\\b6_db_tools.py snapshot ROOT OUT [FOLDER ...]
    python scripts\\b6_db_tools.py compare ROOT SNAPSHOT

``inspect`` and ``manifest-check`` only read. ``inspect`` reads the database with
``immutable=1`` when there is no ``-wal``; when there is one, it reads a byte copy of the
file and ``-wal`` (opening the real ``-wal`` would rewrite the ``-shm``). It fails if the
file, ``-wal`` or ``-shm`` changed in size, time or SHA-256 while it ran. ``backup`` writes only the
new file DEST and its ``DEST.json`` record (it refuses an existing DEST or record); see
``backup`` for how it reads the source without changing it. ``snapshot`` writes only
OUT. None of them prints secrets: they print counts, hashes, the schema revision and
the storage-state value, never row contents.
Exit code 0 means every check passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

EXCLUDED_PARTS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def connect_read_only(db: Path) -> sqlite3.Connection:
    wal = db.with_name(db.name + "-wal")
    options = "mode=ro" if wal.exists() else "mode=ro&immutable=1"
    c = sqlite3.connect(f"{db.resolve().as_uri()}?{options}", uri=True, isolation_level=None)
    c.execute("PRAGMA query_only=1")
    return c


def inspect(args: argparse.Namespace) -> int:
    db = Path(args.db)
    if not db.is_file():
        print(f"FAIL: no database at {db}")
        return 1
    # Never read through the real -wal: that rewrites the -shm. With a -wal present, read
    # a byte copy of the file and -wal, merged in a temporary folder (see backup).
    before = _fingerprint(db)
    ok = True
    workdir: Path | None = None
    read_path = db
    if before["-wal"] is not None:
        workdir = Path(tempfile.mkdtemp(prefix="threat-inspect-"))
        read_path = _copy_snapshot(db, workdir)
        merge = sqlite3.connect(read_path, isolation_level=None)
        try:
            merge.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        finally:
            merge.close()
        print("Read from a byte copy of the file and its -wal (the -wal is not opened).")
    c = connect_read_only(read_path)
    try:
        print(f"SQLite library: {sqlite3.sqlite_version}")
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        revision = None
        if "alembic_version" in tables:
            row = c.execute("SELECT version_num FROM alembic_version").fetchone()
            revision = row[0] if row else None
        print(f"Schema revision: {revision}")
        state = int(c.execute("PRAGMA user_version").fetchone()[0])
        print(f"Storage state (user_version): 0x{state & 0xFFFFFFFF:08x}")
        with db.open("rb") as handle:  # header bytes 18-19: 2 = WAL (read directly; an
            header = handle.read(20)    # immutable connection would report 'delete')
        mode = "wal" if header[18:20] == bytes([2, 2]) else "rollback"
        print(f"Journal mode (file header): {mode}")
        print(f"Page size: {c.execute('PRAGMA page_size').fetchone()[0]}; "
              f"pages: {c.execute('PRAGMA page_count').fetchone()[0]}; "
              f"free-list pages: {c.execute('PRAGMA freelist_count').fetchone()[0]}")
        integrity = [r[0] for r in c.execute("PRAGMA integrity_check")]
        print(f"integrity_check: {'ok' if integrity == ['ok'] else integrity[:5]}")
        ok &= integrity == ["ok"]
        fk = c.execute("PRAGMA foreign_key_check").fetchall()
        print(f"foreign_key_check: {len(fk)} problem(s)")
        ok &= not fk
        for table in ("users", "refresh_tokens", "audit_logs", "detection_runs",
                      "alert_policies", "alerts", "alert_events"):
            if table in tables:
                n = c.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
                print(f"rows in {table}: {n}")
        if args.expect_revision is not None and revision != args.expect_revision:
            print(f"FAIL: expected revision {args.expect_revision}")
            ok = False
        if args.expect_state is not None and state != int(args.expect_state, 16):
            print(f"FAIL: expected storage state {args.expect_state}")
            ok = False
    finally:
        c.close()
        if workdir is not None:
            shutil.rmtree(workdir, ignore_errors=True)
    after = _fingerprint(db)
    if after != before:
        changed = ", ".join(k for k in before if before[k] != after[k])
        print(f"FAIL: the database files changed while they were inspected ({changed})")
        ok = False
    else:
        print("Database file, -wal and -shm unchanged (size, time and SHA-256).")
    main = before["db"]
    assert main is not None  # the file exists (checked above)
    print(f"Database SHA-256: {main['sha256']}")
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


SIDE_SUFFIXES = ("", "-wal", "-shm")


def _fingerprint(db: Path) -> dict[str, dict[str, object] | None]:
    """Size, modification time and SHA-256 of the database file and its side files
    (None for an absent one). Read with plain file reads: nothing is changed."""
    out: dict[str, dict[str, object] | None] = {}
    for suffix in SIDE_SUFFIXES:
        path = db.with_name(db.name + suffix)
        if not path.exists():
            out[suffix or "db"] = None
            continue
        st = path.stat()
        out[suffix or "db"] = {"bytes": st.st_size, "mtime_ns": st.st_mtime_ns,
                               "sha256": sha256(path)}
    return out


def _take_process_lock(db: Path) -> object:
    """The application's own lock (``<database folder>/threat_api.lock``). Every server
    and database-changing command holds it, so while the backup holds it nothing of the
    application can write. Raises RuntimeError when it is held or cannot be taken."""
    try:
        from threat_api.core.process_lock import LockHeld, ProcessLock
    except ImportError as exc:  # run with a Python that does not have the backend
        raise RuntimeError("cannot take the application's process lock: threat_api is "
                           f"not importable ({exc}). Use the project's .venv Python.") from exc
    lock = ProcessLock(db.parent / "threat_api.lock", "backup")
    try:
        return lock.acquire()
    except LockHeld:
        raise RuntimeError("the server or a database-changing command is running "
                           "(the process lock is held). Stop it first.") from None


def _copy_snapshot(db: Path, folder: Path) -> Path:
    """Byte copies of the database file and its -wal (when present) into ``folder``.
    The -shm is not copied: it is only an index of the -wal, which SQLite rebuilds from
    the -wal when the copy is opened."""
    copy = folder / db.name
    shutil.copyfile(db, copy)
    wal = db.with_name(db.name + "-wal")
    if wal.exists():
        shutil.copyfile(wal, copy.with_name(copy.name + "-wal"))
    return copy


def _content(c: sqlite3.Connection) -> dict[str, object]:
    """What a backup must preserve: schema revision, storage state, schema, row counts."""
    tables = sorted(r[0] for r in c.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"))
    revision = None
    if "alembic_version" in tables:
        row = c.execute("SELECT version_num FROM alembic_version").fetchone()
        revision = row[0] if row else None
    schema = hashlib.sha256("\n".join(
        f"{r[0]}|{r[1]}|{r[2]}" for r in c.execute(
            "SELECT type, name, coalesce(sql, '') FROM sqlite_schema ORDER BY type, name")
    ).encode()).hexdigest().upper()
    return {"alembic_revision": revision,
            "user_version": int(c.execute("PRAGMA user_version").fetchone()[0]) & 0xFFFFFFFF,
            "schema_sha256": schema,
            "rows": {t: int(c.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0])
                     for t in tables}}


def backup(args: argparse.Namespace) -> int:
    """Back up a stopped database, including everything committed in its -wal.

    A leftover -wal file does not mean the database is in use: SQLite leaves it behind
    when the last connection is not closed cleanly, and a TRUNCATE checkpoint empties
    it without deleting it. Instead, the application's process lock is taken for the
    whole backup, so no server or database-changing command can run meanwhile.

    The source is never opened with SQLite, so no read mark, checkpoint or recovery can
    touch its files. Its file, -wal and -shm are fingerprinted (size, time, SHA-256),
    and the file and -wal are copied byte for byte into a private temporary folder next
    to DEST. Opening that copy replays the -wal: every committed transaction is
    included, and frames of an unfinished one are ignored. SQLite's online backup API
    then copies it into DEST.

    The result is reported only if:
    * the source fingerprints are unchanged afterwards (otherwise something wrote to it
      during the backup);
    * DEST passes integrity_check and foreign_key_check;
    * DEST has the source's schema revision, storage state, schema and row counts;
    * DEST matches --expect-revision / --expect-state when given.

    On any failure, DEST and its side files (all created by this run) are removed, and
    no record is written. An existing DEST or DEST.json is never touched.
    """
    db, dest = Path(args.db), Path(args.dest)
    record_path = dest.with_name(dest.name + ".json")
    if not db.is_file():
        print(f"FAIL: no database at {db}")
        return 1
    side_files = [dest.with_name(dest.name + s) for s in ("-wal", "-shm", "-journal")]
    for existing in (dest, record_path, *side_files):
        if existing.exists():
            print(f"FAIL: {existing} already exists; choose a new name (nothing was overwritten)")
            return 1
    try:
        lock = _take_process_lock(db)
    except RuntimeError as exc:
        print(f"FAIL: {exc}")
        return 1

    created_parent = not dest.parent.exists()
    created: list[Path] = []
    workdir: Path | None = None
    problems: list[str] = []
    record: dict[str, object] = {}
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        before = _fingerprint(db)
        wal_bytes = before["-wal"]["bytes"] if before["-wal"] else None  # type: ignore[index]
        print(f"Source: {db.resolve()}")
        print(f"Source -wal: {'absent' if wal_bytes is None else f'{wal_bytes} bytes'}; "
              f"-shm: {'absent' if before['-shm'] is None else 'present'}")

        # Reserve DEST: exclusive creation, so an existing file is never overwritten
        # even if one appeared after the check above.
        with dest.open("xb"):
            pass
        created.append(dest)
        created += [dest.with_name(dest.name + s) for s in ("-wal", "-shm", "-journal")]

        workdir = Path(tempfile.mkdtemp(prefix=".backup-snapshot-", dir=dest.parent))
        copy = _copy_snapshot(db, workdir)
        source = sqlite3.connect(copy, isolation_level=None)  # replays the copied -wal
        try:
            source_content = _content(source)
            source_integrity = [r[0] for r in source.execute("PRAGMA integrity_check")]
            target = sqlite3.connect(dest)
            try:
                source.backup(target)
            finally:
                target.close()
        finally:
            source.close()

        after = _fingerprint(db)
        if after != before:
            changed = [k for k in before if before[k] != after[k]]
            problems.append(f"the source changed during the backup ({', '.join(changed)}): "
                            "another program wrote to it")
        if source_integrity != ["ok"]:
            problems.append(f"the source fails integrity_check: {source_integrity[:5]}")

        check = connect_read_only(dest)
        try:
            dest_integrity = [r[0] for r in check.execute("PRAGMA integrity_check")]
            dest_fk = check.execute("PRAGMA foreign_key_check").fetchall()
            dest_content = _content(check)
            pages = int(check.execute("PRAGMA page_count").fetchone()[0])
        finally:
            check.close()
        if dest_integrity != ["ok"]:
            problems.append(f"the backup fails integrity_check: {dest_integrity[:5]}")
        if dest_fk:
            problems.append(f"the backup has {len(dest_fk)} foreign-key violation(s)")
        if dest_content != source_content:
            diff = [k for k in source_content if source_content[k] != dest_content.get(k)]
            problems.append(f"the backup differs from the source in: {', '.join(diff)}")
        revision = dest_content["alembic_revision"]
        if args.expect_revision is not None and revision != args.expect_revision:
            problems.append(f"schema revision is {dest_content['alembic_revision']}, "
                            f"expected {args.expect_revision}")
        state = dest_content["user_version"]
        if args.expect_state is not None and state != int(args.expect_state, 16):
            problems.append(f"storage state is 0x{dest_content['user_version']:08x}, "
                            f"expected {args.expect_state}")
        if not problems:
            record = {
                "source": str(db.resolve()), "backup": str(dest.resolve()),
                "created_utc": datetime.now(UTC).isoformat(timespec="seconds"),
                "backup_sha256": sha256(dest), "integrity_check": dest_integrity[:5],
                "foreign_key_violations": len(dest_fk),
                "user_version": f"0x{dest_content['user_version']:08x}",
                "alembic_revision": dest_content["alembic_revision"],
                "schema_sha256": dest_content["schema_sha256"],
                "rows": dest_content["rows"], "page_count": pages,
                "method": "process lock held; byte copy of the file and -wal; "
                          "SQLite online backup API from the copy",
                "source_files": {k: (None if v is None else {"bytes": v["bytes"],
                                                             "sha256": v["sha256"]})
                                 for k, v in before.items()},
            }
            with record_path.open("x", encoding="utf-8") as out:
                out.write(json.dumps(record, indent=2))
    except (OSError, sqlite3.Error) as exc:
        problems.append(f"{type(exc).__name__}: {exc}")
    finally:
        if workdir is not None:
            shutil.rmtree(workdir, ignore_errors=True)
        release = getattr(lock, "release", None)
        if callable(release):
            release()

    if problems:
        for path in created:  # only what this run created
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        if created_parent:
            try:
                dest.parent.rmdir()  # only if it is empty
            except OSError:
                pass
        for problem in problems:
            print(f"FAIL: {problem}")
        print("No backup was kept (only files this run had created were removed).")
        print("RESULT: FAIL")
        return 1
    print(json.dumps(record, indent=2))
    print("RESULT: PASS")
    return 0


def manifest_check(args: argparse.Namespace) -> int:
    root, manifest = Path(args.root), Path(args.manifest)
    bad = 0
    total = 0
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        expected, rel = line.split("  ", 1)
        total += 1
        path = root / Path(rel.replace("\\", "/"))
        if not path.is_file():
            print(f"MISSING  {rel}")
            bad += 1
            continue
        actual = sha256(path)
        if actual != expected.upper():
            print(f"DIFFERS  {rel}  expected {expected[:12]}... got {actual[:12]}...")
            bad += 1
    print(f"{total - bad} of {total} files match the manifest")
    print("RESULT: PASS" if bad == 0 else "RESULT: FAIL")
    return 0 if bad == 0 else 1


def _files(root: Path, folders: list[str]) -> dict[str, str]:
    out = {}
    for folder in folders:
        base = root / folder
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and not (EXCLUDED_PARTS & set(p.parts)) and \
                    ".egg-info" not in str(p):
                out[p.relative_to(root).as_posix()] = sha256(p)
    return out


def snapshot(args: argparse.Namespace) -> int:
    root = Path(args.root)
    folders = args.folders or ["ml", "models", "reports", "data/raw", "data/test_uploads"]
    files = _files(root, folders)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps({"folders": folders, "files": files}, indent=1),
                              encoding="utf-8")
    print(f"Recorded {len(files)} files under {', '.join(folders)}")
    return 0


def compare(args: argparse.Namespace) -> int:
    root = Path(args.root)
    saved = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    now = _files(root, saved["folders"])
    before = saved["files"]
    changed = sorted(k for k in before.keys() & now.keys() if before[k] != now[k])
    missing = sorted(before.keys() - now.keys())
    added = sorted(now.keys() - before.keys())
    for label, names in (("CHANGED", changed), ("MISSING", missing), ("ADDED", added)):
        for name in names:
            print(f"{label}  {name}")
    ok = not (changed or missing or added)
    print(f"{len(before)} files recorded; {len(changed)} changed, {len(missing)} missing, "
          f"{len(added)} added")
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("inspect")
    p.add_argument("db")
    p.add_argument("--expect-revision")
    p.add_argument("--expect-state")
    p = sub.add_parser("backup")
    p.add_argument("db")
    p.add_argument("dest")
    p.add_argument("--expect-revision")
    p.add_argument("--expect-state")
    p = sub.add_parser("manifest-check")
    p.add_argument("root")
    p.add_argument("manifest")
    p = sub.add_parser("snapshot")
    p.add_argument("root")
    p.add_argument("out")
    p.add_argument("folders", nargs="*")
    p = sub.add_parser("compare")
    p.add_argument("root")
    p.add_argument("snapshot")
    args = parser.parse_args(argv)
    handlers = {"inspect": inspect, "backup": backup, "manifest-check": manifest_check,
                "snapshot": snapshot, "compare": compare}
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
