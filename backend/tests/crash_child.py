"""Child process for the process-kill tests (not a test module).

Runs one upload through the real pipeline and stops dead at a chosen point: it prints
PAUSED and sleeps until the parent kills it with SIGKILL. Settings come from the
environment the parent test set up.

usage: crash_child.py <point> <csv> <username> <models dir>
       crash_child.py quarantine_<point>      (start-up recovery, killed mid-move)
"""

from __future__ import annotations

import os
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from threat_api import config  # noqa: E402
from threat_api.db.models import User  # noqa: E402
from threat_api.inference.provider import load_active_model  # noqa: E402
from threat_api.services import runs as runs_service  # noqa: E402
from threat_api.services.csv_upload import parse_csv  # noqa: E402
from threat_api.storage import fileops, results_file  # noqa: E402
from threat_api.storage.accounting import Reservation, limited_transaction  # noqa: E402
from threat_api.storage.layout import ensure_dirs  # noqa: E402
from threat_api.storage.results_file import ResultsCatalog  # noqa: E402


def pause() -> None:
    print("PAUSED", flush=True)
    while True:
        time.sleep(60)


def install(point: str) -> None:
    writes = {"n": 0}
    real_write = results_file.ResultsWriter.write

    def write(self: Any, rows: Any, limit: int) -> None:
        writes["n"] += 1
        if writes["n"] == 2 and point == "between_batches":
            pause()
        if writes["n"] == 2 and point == "mid_batch":
            results_file.set_max_page_count(self._connection, limit)
            marks = ",".join("?" * len(results_file.COLUMNS))
            self._connection.execute("BEGIN")
            self._connection.executemany(f"INSERT INTO records VALUES ({marks})", rows)
            pause()  # killed inside the uncommitted batch (no journal)
        real_write(self, rows, limit)

    results_file.ResultsWriter.write = write  # type: ignore[method-assign]

    real_verify = runs_service.verify_build

    def verify(path: Path, expected: Any) -> Any:
        if point == "before_gate":
            pause()
        verified = real_verify(path, expected)
        if point == "after_hash":
            pause()
        return verified

    runs_service.verify_build = verify  # type: ignore[assignment]

    real_rename = fileops.Guard.rename_noreplace

    def rename(self: Any, target: Path) -> None:
        if point == "after_link":  # POSIX: both names exist, link count 2
            os.link(self.path, target)
            fileops.fsync_folder(Path(target).parent)
            pause()
        real_rename(self, target)

    fileops.Guard.rename_noreplace = rename  # type: ignore[method-assign]

    real_publish = runs_service.publish

    def publish(verified: Any, final: Path) -> None:
        real_publish(verified, final)
        if point == "after_rename":
            pause()

    runs_service.publish = publish  # type: ignore[assignment]

    real_limited = runs_service.limited_transaction

    @contextmanager
    def limited(url: str, name: str, **kwargs: Any) -> Any:
        with real_limited(url, name, **kwargs) as pair:
            yield pair
            if name == "T3" and point == "inside_t3":
                pause()  # the update is flushed, COMMIT has not run

    runs_service.limited_transaction = limited  # type: ignore[assignment]

    real_adopt = ResultsCatalog.adopt

    def adopt(self: Any, run_id: str, guard: Any) -> None:
        if point == "after_t3_commit":
            pause()
        real_adopt(self, run_id, guard)

    ResultsCatalog.adopt = adopt  # type: ignore[method-assign]


def recover_and_pause(point: str) -> None:
    """Run start-up recovery and stop dead at one step of a quarantine move."""
    from threat_api.storage import recovery
    from threat_api.storage.layout import quarantine_dir_for

    settings = config.get_settings()
    quarantine = quarantine_dir_for(settings)
    real_move = fileops.Guard.move_noreplace

    def move(self: Any, target: Path) -> Any:
        moving = Path(target).parent == quarantine and Path(target).name.endswith(
            ".quarantined")
        if moving and point == "quarantine_after_record_written":
            pause()
        if moving and point == "quarantine_after_link":  # POSIX: two names, one file
            os.link(self.path, target)
            fileops.fsync_folder(quarantine)
            pause()
        return real_move(self, target)

    fileops.Guard.move_noreplace = move  # type: ignore[method-assign]
    if point == "quarantine_after_rename":
        recovery._file_record = lambda *a, **k: pause()  # type: ignore[assignment]
    if point == "quarantine_after_record_filed":
        recovery._audit_move = lambda *a, **k: pause()  # type: ignore[assignment]
    recovery.recover(settings)
    print("FINISHED", flush=True)


def main() -> None:
    if sys.argv[1].startswith("quarantine_"):
        recover_and_pause(sys.argv[1])
        return
    point, csv, username, models = sys.argv[1:5]
    install(point)
    settings = config.get_settings()
    runs_dir = ensure_dirs(settings)
    model = load_active_model(Path(models))
    parsed = parse_csv(Path(csv), max_rows=100_000, max_rejected_fraction=0.1)
    run_id = "0b0e2c3a-1111-4222-8333-444455556666"
    reservation = Reservation.create(runs_dir / f"run-{run_id}.reserve")
    reservation.release_transaction("T1")
    with limited_transaction(settings.database_url, "T1",
                             busy_timeout_ms=settings.sqlite_busy_timeout_ms) as (db, t1):
        user = db.scalars(select(User).where(User.username == username)).one()
        run = runs_service.create_run(db, user=user, filename="f.csv", sha256="a" * 64,
                                      size=1, allow_duplicate=True, parsed=parsed,
                                      provider=model, client_ip=None, run_id=run_id)
    job = runs_service.Job(settings=settings, run_id=run.id, parsed=parsed, provider=model,
                           reliability={"Normal": "normal"}, store_features="flagged",
                           reservation=reservation, catalog=ResultsCatalog(runs_dir), t1=t1)
    runs_service.process_run(job, threading.Event())
    print("FINISHED", flush=True)


if __name__ == "__main__":
    main()
