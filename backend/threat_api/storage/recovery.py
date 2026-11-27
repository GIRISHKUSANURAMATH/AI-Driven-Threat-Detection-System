"""Start-up recovery of results storage, and the (simplified) quarantine.

Runs after the process lock is taken and before any request is accepted:

1. interrupted quarantine moves are finished (see "Quarantine moves" below);
2. every ``pending``/``running`` run is finished with T3-interrupted (one limited
   transaction per run, with a freshly reserved T3 share, or ``unavailable``);
3. every regular file in ``runs/`` is classified against the run with the UUID in its
   name and against every row referencing it:

   * a completed run that references exactly this file (and nothing else does): kept;
   * a failed run with no reference: a published file whose completion was never
     recorded, quarantined (``completion_not_recorded``), never deleted;
   * anything else (another reference, duplicate references, no run): quarantined;
   * a second name of a file already in quarantine (a move interrupted after its hard
     link): the extra name is removed, never the file;
   * ``.building`` and ``.reserve``: deleted, never opened with SQLite (never published);
   * symbolic links, folders and unknown names: left alone and logged;

4. quarantined files without an audit entry get one, rebuilt from their record file.
   A record that is missing, malformed or unreadable is never guessed at: the entry
   keeps the original name, reason, size and SHA-256 empty, states the condition
   (``metadata_missing`` / ``metadata_malformed`` / ``metadata_unreadable``) and the
   observed size and hash. Record files are never deleted, rewritten or renamed.

What a record can and cannot prove. Records are plain files and are not signed. A
record is checked only for structure (the five fields, their formats, that it names its
own file) and compared with the file it describes (size and SHA-256). Anyone who can
write to ``runs/`` or ``runs/quarantine/`` can write a record that passes every check,
so a record is never treated as authentic: an audit entry rebuilt from one says so
(``rebuilt_from_record``, ``record_authenticated: false``). Entries written at the time
of the move (``recorded_by: move``) hold the values the application itself observed and
take precedence over any record file. A record never decides whether data is moved or
deleted: data files are moved and second names removed only by name patterns, run rows
and file identity.

Quarantine moves. Before a file is moved, a record (original name, quarantine name,
size, SHA-256, reason) is written and flushed to ``runs/<quarantine name>.intent``.
The file is then renamed (never replacing anything) to
``runs/quarantine/<run>.<UTC time>.<random>.db.quarantined``, and the record is renamed
next to it as ``<quarantine name>.json``. Only then is ``quarantine.moved`` audited. If
the audit write fails, the move still stands and the next start-up rebuilds the entry
from the record; an entry is recognised as recorded by its quarantine name. Nothing in
``runs/quarantine/`` is ever deleted, replaced, restored or renamed by the application:
files are listed by ``quarantine list`` and left for the operator. They are never served.

If T3-interrupted cannot commit, ``RecoveryIncomplete`` is raised and the server
refuses to start (``recovery_incomplete``) rather than run with an active run.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select, update

from ..config import Settings
from ..db.models import AuditLog, DetectionRun
from ..db.session import get_engine, session_factory
from ..db.types import utc_now
from . import fileops
from .layout import ensure_dirs, quarantine_dir_for, runs_dir_for

logger = logging.getLogger(__name__)

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
FINAL = re.compile(rf"run-({_UUID})\.db")
BUILDING = re.compile(rf"run-({_UUID})\.building")
RESERVE = re.compile(rf"run-({_UUID})\.reserve")
_QUARANTINED = rf"run-({_UUID})\.\d{{8}}T\d{{6}}Z\.[0-9a-f]{{8}}\.db\.quarantined"
QUARANTINED = re.compile(_QUARANTINED)
INTENT = re.compile(rf"({_QUARANTINED})\.intent")  # in runs/: a move about to happen
RECORD = re.compile(rf"({_QUARANTINED})\.json")  # in runs/quarantine/: the move's record
RECORD_FIELDS = ("original", "quarantine_name", "size", "sha256", "reason")
T3_SHARE = 256 * 1024 + 2_621_440  # 0.25 MiB main-database + 2.5 MiB WAL estimate


class RecoveryIncomplete(Exception):
    code = "recovery_incomplete"


@dataclass
class RecoveryReport:
    interrupted: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    quarantined: list[tuple[str, str]] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    ignored: list[str] = field(default_factory=list)
    moves_finished: list[str] = field(default_factory=list)
    bad_records: list[tuple[str, str]] = field(default_factory=list)
    audits_added: int = 0
    audit_failures: int = 0


def _audit(settings: Settings, action: str, details: dict[str, Any], target: str | None,
           outcome: str = "success") -> None:
    from ..services import audit

    # Stage B6: class audit_only. A refused write raises; callers count it as an audit
    # failure, and the next start-up records it again (quarantine.moved is idempotent
    # by name - the record file stays next to the quarantined file).
    audit.write(settings, action=action, outcome=outcome, target_type="results_file",
                target_id=target, details=details)


def _write_record(path: Path, record: dict[str, Any]) -> None:
    """Create ``path`` (never replacing anything) holding ``record``, flushed to disk."""
    data = json.dumps(record, sort_keys=True).encode("utf-8")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    fileops.fsync_folder(path.parent)


METADATA_FOUND = "metadata_found"
METADATA_MISSING = "metadata_missing"  # no record file at all
METADATA_MALFORMED = "metadata_malformed"  # a record file that is not a valid record
METADATA_UNREADABLE = "metadata_unreadable"  # a record that exists but cannot be read
MAX_RECORD_BYTES = 4096
_SHA256 = re.compile(r"[0-9a-f]{64}")
_REASON = re.compile(r"[a-z_]{1,64}")


@dataclass(frozen=True)
class RecordRead:
    """The outcome of reading a move record: its condition, and the record only when
    it is complete and valid. ``problem`` is a fixed description, never file content."""

    status: str
    record: dict[str, Any] | None = None
    problem: str | None = None


def _validate_record(data: bytes, name: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        record = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, "not valid UTF-8 JSON"
    if not isinstance(record, dict):
        return None, "not a JSON object"
    if set(record) != set(RECORD_FIELDS):
        return None, "fields missing or unexpected"
    original, size = record["original"], record["size"]
    if not isinstance(original, str) or not FINAL.fullmatch(original):
        return None, "original is not a results file name"
    if record["quarantine_name"] != name:
        return None, "names a different quarantined file"
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        return None, "size is not a non-negative integer"
    if not isinstance(record["sha256"], str) or not _SHA256.fullmatch(record["sha256"]):
        return None, "sha256 is not a SHA-256"
    if not isinstance(record["reason"], str) or not _REASON.fullmatch(record["reason"]):
        return None, "reason is not a reason code"
    return {k: record[k] for k in RECORD_FIELDS}, None


def _read_record(path: Path, name: str) -> RecordRead:
    """Read the move record at ``path`` for quarantined file ``name``. Never follows a
    link and never trusts a record that is incomplete, inconsistent or unreadable."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return RecordRead(METADATA_MISSING)
    except OSError:
        return RecordRead(METADATA_UNREADABLE, problem="cannot be inspected")
    if not stat.S_ISREG(st.st_mode):
        return RecordRead(METADATA_UNREADABLE, problem="not a regular file")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_RECORD_BYTES + 1)
    except FileNotFoundError:
        return RecordRead(METADATA_MISSING)
    except OSError:
        return RecordRead(METADATA_UNREADABLE, problem="cannot be read")
    if len(data) > MAX_RECORD_BYTES:
        return RecordRead(METADATA_MALFORMED, problem="larger than any valid record")
    record, problem = _validate_record(data, name)
    if record is None:
        return RecordRead(METADATA_MALFORMED, problem=problem)
    return RecordRead(METADATA_FOUND, record)


def _find_record(settings: Settings, name: str) -> tuple[RecordRead, str]:
    """The record for quarantined ``name``: next to it, else still in runs/ (a move
    whose record could not be filed). Returns the read and where it was looked for."""
    beside = _read_record(quarantine_dir_for(settings) / f"{name}.json", name)
    if beside.status != METADATA_MISSING:
        return beside, f"quarantine/{name}.json"
    pending = _read_record(runs_dir_for(settings) / f"{name}.intent", name)
    if pending.status != METADATA_MISSING:
        return pending, f"runs/{name}.intent"
    return beside, f"quarantine/{name}.json"


def _file_record(intent: Path, record_path: Path) -> None:
    """Move a move's record from runs/ next to its quarantined file (never replacing)."""
    with fileops.Guard(intent, delete=True) as guard:
        guard.rename_noreplace(record_path)


def _audit_move(settings: Settings, record: dict[str, Any], **extra: Any) -> bool:
    """Write quarantine.moved; False (logged) if the database write fails."""
    try:
        _audit(settings, "quarantine.moved", {**record, **extra}, record["quarantine_name"])
        return True
    except Exception:  # noqa: BLE001 - the move stands; the next start-up retries
        logger.exception("Could not audit the quarantine of %s; the next start-up "
                         "records it from %s.json", record["original"],
                         record["quarantine_name"])
        return False


def flush_outcome(file_flushed: bool, destination: str, source: str) -> dict[str, str]:
    """What is known about a completed move's durability, stated explicitly.

    ``file_flush``: the moved file's own flush (FlushFileBuffers / fsync).
    ``destination_directory_flush`` / ``source_directory_flush``: the two folder flushes
    reported by ``Guard.move_noreplace`` (``succeeded``, ``failed``, ``not_attempted``
    when the original name was kept, ``not_performed`` on Windows, which offers no
    unprivileged folder flush). ``directory_flush`` summarises them: ``succeeded`` only
    if both succeeded, ``not_performed`` on Windows, otherwise ``failed``.
    ``move_durability``: ``confirmed_by_flushes`` only when the file and both folders
    were flushed; otherwise ``unconfirmed``. On Windows it is therefore always
    ``unconfirmed``: the directory entry depends on file-system journaling, which this
    application cannot verify.
    """
    if destination == source == "not_performed":
        directory = "not_performed"
    elif destination == source == "succeeded":
        directory = "succeeded"
    else:
        directory = "failed"
    durable = file_flushed and directory == "succeeded"
    return {"file_flush": "succeeded" if file_flushed else "failed",
            "directory_flush": directory,
            "destination_directory_flush": destination,
            "source_directory_flush": source,
            "move_durability": "confirmed_by_flushes" if durable else "unconfirmed"}


UNKNOWN_FLUSH = {"file_flush": "unknown", "directory_flush": "unknown",
                 "destination_directory_flush": "unknown",
                 "source_directory_flush": "unknown", "move_durability": "unconfirmed"}


def quarantine_file(settings: Settings, path: Path, reason: str) -> str:
    """Move ``path`` into quarantine without replacing anything; returns the new name.

    Order: write and flush the record (runs/<name>.intent), rename the file, rename the
    record next to it, audit. A failure before the rename leaves the file untouched
    where it was; the next start-up resolves any left-over record (see ``recover``).
    An audit failure is logged, not raised: the move and its record stand.
    """
    folder = quarantine_dir_for(settings)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    runs = path.parent
    match = FINAL.fullmatch(path.name)
    stem = f"run-{match.group(1)}" if match else "run-00000000-0000-0000-0000-000000000000"
    # Write access is needed for the flush after the rename (FlushFileBuffers on Windows
    # refuses a handle without it); the file's content is never written.
    with fileops.Guard(path, write=True, delete=True, share_read_only=True) as guard:
        size, sha = guard.size(), guard.sha256()
        for _attempt in range(5):
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            name = f"{stem}.{stamp}.{secrets.token_hex(4)}.db.quarantined"
            target, record_path = folder / name, folder / f"{name}.json"
            intent = runs / f"{name}.intent"
            if os.path.lexists(target) or os.path.lexists(record_path):
                continue
            record = {"original": path.name, "quarantine_name": name, "size": size,
                      "sha256": sha, "reason": reason}
            try:
                _write_record(intent, record)
            except FileExistsError:
                continue
            try:
                moved = guard.move_noreplace(target)
            except FileExistsError:  # nothing was moved: this record is void
                os.unlink(intent)
                fileops.fsync_folder(runs)
                continue
            break
        else:
            raise FileExistsError(f"no free quarantine name for {path.name}")
        # The rename has been observed to succeed in this process. What is known about
        # its durability is recorded explicitly (see flush_outcome).
        file_flushed = True
        try:
            guard.flush()
        except OSError:  # the move has happened; record and audit it, durability unknown
            file_flushed = False
            logger.warning("Quarantined %s as %s, but flushing it failed: the move was "
                           "observed, its durability is not confirmed", path.name, name,
                           exc_info=True)
    flushes = flush_outcome(file_flushed, moved.destination_flush, moved.source_flush)
    if moved.original_kept or moved.source_flush == "failed":
        logger.warning("Quarantined %s as %s, but a folder flush failed (destination %s, "
                       "source %s%s): the move was observed, its durability is not "
                       "confirmed", path.name, name, moved.destination_flush,
                       moved.source_flush, "; the original name was kept and is removed "
                       "at a later start-up" if moved.original_kept else "")
    try:
        _file_record(intent, record_path)
    except OSError:  # the record stays in runs/; the next start-up files it
        logger.exception("Could not file the quarantine record for %s", name)
    _audit_move(settings, record, recorded_by="move", move_observed=True,
                original_name_kept=moved.original_kept, **flushes)
    logger.warning("Quarantined %s as %s (%s)", path.name, name, reason)
    return name


def _finish_moves(settings: Settings, runs: Path, report: RecoveryReport) -> None:
    """Resolve records of moves that were interrupted (runs/<name>.intent)."""
    folder = quarantine_dir_for(settings)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for intent in sorted(runs.iterdir()):
        match = INTENT.fullmatch(intent.name)
        if not match:
            continue
        name = match.group(1)
        read = _read_record(intent, name)
        target = folder / name
        if read.record is None:  # never acted on: left in place for the operator
            logger.error("Quarantine record %s is %s (%s); left in place", intent.name,
                         read.status, read.problem)
            report.ignored.append(intent.name)
            report.bad_records.append((intent.name, read.status))
            continue
        record = read.record
        original = runs / record["original"]
        if not os.path.lexists(target):
            if original.is_file():  # the move never happened; the file is untouched
                os.unlink(intent)
                fileops.fsync_folder(runs)
                report.deleted.append(intent.name)
            else:
                logger.error("Quarantine record %s names neither an existing original nor "
                             "a quarantined file; left in place", intent.name)
                report.ignored.append(intent.name)
            continue
        # A second name left at ``original`` by a move interrupted after its hard link
        # is removed by the classification pass, which checks every unserved file.
        record_path = folder / f"{name}.json"
        if os.path.lexists(record_path):
            # Filing the record was itself interrupted after its hard link: the .intent
            # is another name of the filed record. Only that extra name is removed.
            if not _drop_second_name(intent, record_path, report):
                logger.error("A different record already exists as %s; %s left in place",
                             record_path.name, intent.name)
                report.ignored.append(intent.name)
            continue
        try:
            _file_record(intent, folder / f"{name}.json")
            report.moves_finished.append(name)
        except OSError:
            logger.exception("Could not file the quarantine record %s", intent.name)
            report.ignored.append(intent.name)


def _drop_second_name(original: Path, target: Path, report: RecoveryReport) -> bool:
    """If ``original`` is another name of the quarantined ``target`` (a move interrupted
    after its hard link), remove that name only. The data stays under ``target``."""
    if not original.is_file() or original.is_symlink():
        return False
    mine, theirs = fileops.identity_of(original), fileops.identity_of(target)
    if mine is None or mine != theirs or os.lstat(target).st_nlink < 2:
        return False
    try:  # the quarantine name must be durable before the other name is removed
        fileops.fsync_folder(target.parent)
    except OSError:
        logger.warning("Kept both names of %s: flushing %s failed", target.name,
                       target.parent.name, exc_info=True)
        return False
    os.unlink(original)
    try:
        fileops.fsync_folder(original.parent)
    except OSError:
        logger.warning("Removed the second name %s, but flushing %s failed; the removal "
                       "is not confirmed durable", original.name, original.parent.name,
                       exc_info=True)
    report.moves_finished.append(target.name)
    return True


def _finish_interrupted(settings: Settings, run_id: str) -> list[str]:
    """Delete the run's partial files, then mark it failed. Returns the deleted names."""
    from ..services import audit
    from .accounting import limited_transaction

    runs = runs_dir_for(settings)
    deleted = []
    for name in (f"run-{run_id}.building", f"run-{run_id}.reserve"):
        try:
            os.unlink(runs / name)
            deleted.append(name)
        except FileNotFoundError:
            pass
    if deleted:
        fileops.fsync_folder(runs)
    share_path = runs / f"run-{run_id}.reserve"
    state = "recreated"
    placeholder = None
    try:
        placeholder = fileops.Placeholder(share_path, T3_SHARE)
        placeholder.resize(0)  # release the T3 share just before the transaction
    except (fileops.AllocationUnverified, OSError):
        state = "unavailable"
    try:
        with limited_transaction(settings.database_url, "T3-interrupted", full_sync=True,
                                 run_id=run_id,
                                 busy_timeout_ms=settings.sqlite_busy_timeout_ms) as (db, _st):
            db.execute(update(DetectionRun).where(DetectionRun.id == run_id).values(
                status="failed", error_code="interrupted", rows_scored=0,
                finished_at=utc_now()))
            audit.record(db, action="detection.run", outcome="failed",
                         target_type="detection_run", target_id=run_id,
                         details={"reason": "interrupted", "reservation": state})
    except Exception as exc:
        raise RecoveryIncomplete(
            f"could not mark interrupted run {run_id} as failed: {exc}") from exc
    finally:
        if placeholder is not None:
            placeholder.delete()
    return deleted


def _quarantine_identities(settings: Settings) -> dict[Any, Path]:
    folder = quarantine_dir_for(settings)
    found: dict[Any, Path] = {}
    for entry in folder.iterdir():
        if QUARANTINED.fullmatch(entry.name) and stat.S_ISREG(entry.lstat().st_mode):
            identity = fileops.identity_of(entry)
            if identity is not None:
                found[identity] = entry
    return found


def recover(settings: Settings) -> RecoveryReport:
    report = RecoveryReport()
    runs = ensure_dirs(settings)
    factory = session_factory(get_engine(settings))
    _finish_moves(settings, runs, report)
    with factory() as session:
        active = list(session.scalars(
            select(DetectionRun.id).where(DetectionRun.status.in_(("pending", "running")))))
    for run_id in active:
        report.deleted.extend(_finish_interrupted(settings, run_id))
        report.interrupted.append(run_id)

    for entry in sorted(runs.iterdir()):
        try:
            mode = entry.lstat().st_mode
        except FileNotFoundError:
            continue
        if entry.name == "quarantine" and stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            report.ignored.append(entry.name)
            continue
        if BUILDING.fullmatch(entry.name) or RESERVE.fullmatch(entry.name):
            os.unlink(entry)  # never opened with SQLite
            report.deleted.append(entry.name)
            continue
        match = FINAL.fullmatch(entry.name)
        if not match:
            report.ignored.append(entry.name)
            continue
        with factory() as session:
            run = session.get(DetectionRun, match.group(1))
            refs = session.scalar(select(func.count()).select_from(DetectionRun)
                                  .where(DetectionRun.results_file == entry.name)) or 0
        if run is not None and run.status == "completed" and run.results_file == entry.name \
                and refs == 1:
            if run.results_bytes is not None and entry.stat().st_size != run.results_bytes:
                logger.error("Results file %s has an unexpected size; it is refused when "
                             "served", entry.name)
            report.kept.append(entry.name)
            continue
        # Not a served result. If it is another name of a file already in quarantine
        # (a move interrupted after its hard link), only that extra name is removed.
        quarantined = _quarantine_identities(settings)
        twin = quarantined.get(fileops.identity_of(entry)) if quarantined else None
        if twin is not None:  # already in quarantine: never moved a second time
            if not _drop_second_name(entry, twin, report):
                report.ignored.append(entry.name)  # both names kept; next start-up
            continue
        if run is not None and run.status == "failed" and run.results_file is None \
                and refs == 0:
            reason = "completion_not_recorded"  # published, never recorded: kept for review
        elif run is None:
            reason = "orphan"
        elif refs > 1:
            reason = "duplicate_reference"
        elif run.results_file is not None and run.results_file != entry.name:
            reason = "reference_mismatch"
        else:
            reason = "unexpected_reference"
        try:
            report.quarantined.append((entry.name, quarantine_file(settings, entry, reason)))
        except OSError:
            # Left in place: it is never served (its run does not reference it as a
            # completed result) and the next start-up tries again.
            logger.exception("Could not complete the quarantine of %s (%s); it is never "
                             "served, and the next start-up resolves it", entry.name, reason)
            report.ignored.append(entry.name)
    fileops.fsync_folder(runs)

    with factory() as session:
        for run in session.scalars(select(DetectionRun).where(DetectionRun.status == "completed")):
            if run.results_file and not (runs / run.results_file).exists():
                report.missing.append(run.id)
                logger.error("Completed run %s has no results file; reads return "
                             "run_data_missing", run.id)
        audited = set(session.scalars(
            select(AuditLog.target_id).where(AuditLog.action == "quarantine.moved")))
    folder = quarantine_dir_for(settings)
    for entry in sorted(folder.iterdir()):
        if not QUARANTINED.fullmatch(entry.name) or entry.name in audited \
                or not stat.S_ISREG(entry.lstat().st_mode):
            continue
        with fileops.Guard(entry, share_read_only=True) as guard:
            size, sha = guard.size(), guard.sha256()
        read, source = _find_record(settings, entry.name)
        observed = {"recorded_by": "recovery", **UNKNOWN_FLUSH, "metadata": read.status,
                    "metadata_source": source, "sha256_now": sha, "size_now": size}
        if read.record is not None:  # rebuilt from a record that passed its checks
            record = read.record
            # Structure and consistency only: the record is not signed, so its origin
            # cannot be established (see the module notes).
            extra = {**observed, "rebuilt_from_record": True, "record_authenticated": False,
                     "content_matches_record": record["sha256"] == sha
                     and record["size"] == size}
        else:  # missing, malformed or unreadable: nothing is guessed
            record = {"original": None, "quarantine_name": entry.name, "size": None,
                      "sha256": None, "reason": None}
            extra = {**observed, "rebuilt_from_record": False,
                     "record_authenticated": False, "metadata_problem": read.problem}
            if read.status != METADATA_MISSING:
                report.bad_records.append((entry.name, read.status))
            logger.error("Quarantined %s has %s (%s); its audit entry records only what "
                         "was observed", entry.name, read.status, read.problem)
        if _audit_move(settings, record, **extra):
            report.audits_added += 1
        else:
            report.audit_failures += 1
    if report.interrupted or report.deleted or report.quarantined or report.missing \
            or report.moves_finished or report.audit_failures:
        logger.warning("Results recovery: %s", report)
    return report


def quarantine_listing(settings: Settings) -> list[dict[str, Any]]:
    """Quarantined files with their audit entry or record and current hash (read-only).

    A record file (``<name>.json``) is shown with its quarantined file, not on its own;
    any other file in the folder is listed as unrecognised.
    """
    folder = quarantine_dir_for(settings)
    factory = session_factory(get_engine(settings))
    with factory() as session:
        entries = {row.target_id: row for row in session.scalars(
            select(AuditLog).where(AuditLog.action == "quarantine.moved"))}
    listing: list[dict[str, Any]] = []
    if not folder.exists():
        return listing
    for entry in sorted(folder.iterdir()):
        if not stat.S_ISREG(entry.lstat().st_mode):
            continue
        paired = RECORD.fullmatch(entry.name)
        if paired and (folder / paired.group(1)).is_file():
            continue
        audit_row = entries.get(entry.name)
        details = (audit_row.details or {}) if audit_row else {}
        recognised = bool(QUARANTINED.fullmatch(entry.name))
        read = _find_record(settings, entry.name)[0] if recognised else None
        record = read.record if read is not None else None
        source: str | None
        if details.get("sha256"):  # the audit entry's values take precedence
            known = details
            source = "audit_at_move" if details.get("recorded_by") == "move" \
                else "audit_rebuilt_from_record"
        elif record is not None:
            known, source = record, "unauthenticated_record_file"
        else:
            known, source = {}, ("audit_without_record" if audit_row else None)
        with fileops.Guard(entry, share_read_only=True) as guard:
            current = guard.sha256()
            size = guard.size()
        recorded = known.get("sha256")
        listing.append({
            "name": entry.name, "size": size, "sha256": current,
            "recorded_sha256": recorded,
            "matches_record": None if recorded is None else recorded == current,
            "reason": known.get("reason"), "original": known.get("original"),
            "quarantined_at": audit_row.occurred_at.isoformat() if audit_row else None,
            "audited": audit_row is not None, "values_from": source,
            "file_flush": details.get("file_flush"),
            "directory_flush": details.get("directory_flush"),
            "destination_directory_flush": details.get("destination_directory_flush"),
            "source_directory_flush": details.get("source_directory_flush"),
            "original_name_kept": details.get("original_name_kept"),
            "move_durability": details.get("move_durability"),
            "record_authenticated": False,
            "metadata": details.get("metadata") or (read.status if read else None),
            "recognised": recognised,
        })
    return listing
