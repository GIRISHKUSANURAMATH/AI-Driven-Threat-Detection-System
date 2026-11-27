"""Process-kill tests: a real server process is killed (SIGKILL) at each point of a run,
then start-up recovery runs. After recovery the run is either failed with no results
file, or completed with exactly its verified file; no partial file is ever left or served.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import fixture_engine, synthetic_csv
from sqlalchemy import select
from sqlalchemy.orm import Session

from threat_api import config
from threat_api.db.models import AuditLog, DetectionRun, User
from threat_api.db.types import utc_now
from threat_api.storage.layout import ensure_dirs, quarantine_dir_for
from threat_api.storage.recovery import recover
from threat_api.storage.results_file import ResultsCatalog

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="uses SIGKILL")
RUN_ID = "0b0e2c3a-1111-4222-8333-444455556666"
CHILD = Path(__file__).with_name("crash_child.py")

POINTS = {  # point -> (state recovery must reach, whether a published file exists)
    "mid_batch": ("failed", False),
    "between_batches": ("failed", False),
    "before_gate": ("failed", False),
    "after_hash": ("failed", False),  # verified but never published: deleted
    "after_link": ("failed", True),
    "after_rename": ("failed", True),
    "inside_t3": ("failed", True),
    "after_t3_commit": ("completed", True),
}


@pytest.mark.parametrize("point", list(POINTS))
def test_a_kill_at_any_point_is_recovered(
    point: str, tmp_path: Path, migrated_db: Path, model_tree: Path,
    make_user: Callable[..., User],
) -> None:
    make_user("ana", role="analyst")
    settings = config.get_settings()
    runs_dir = ensure_dirs(settings)
    csv = tmp_path / "upload.csv"
    csv.write_bytes(synthetic_csv(6_000, seed=3))  # two scoring chunks, three batches
    child = subprocess.Popen(
        [sys.executable, "-B", str(CHILD), point, str(csv), "ana", str(model_tree / "models")],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ))
    assert child.stdout is not None and child.stderr is not None
    try:
        line = child.stdout.readline().strip()
        assert line == b"PAUSED", (line, child.stderr.read()[-3000:])
        before = sorted(p.name for p in runs_dir.iterdir())
        child.kill()  # POSIX: SIGKILL, so the process gets no chance to clean up
        child.wait(timeout=30)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        child.stdout.close()
        child.stderr.close()

    report = recover(settings)
    after = sorted(p.name for p in runs_dir.iterdir() if p.name != "quarantine")
    with Session(fixture_engine()) as session:
        run = session.get(DetectionRun, RUN_ID)
        assert run is not None
        status, error, results = run.status, run.error_code, run.results_file
    print(point, "before kill:", before, "after recovery:", after, report)

    state, published = POINTS[point]
    assert status == state
    assert not [n for n in after if n.endswith((".building", ".reserve", ".intent"))]
    quarantine = quarantine_dir_for(settings)
    moved = sorted(p.name for p in quarantine.iterdir() if p.name.endswith(".quarantined"))
    if status == "failed":
        assert error == "interrupted" and results is None and after == []
        if published:  # published but never recorded: quarantined, never deleted
            assert len(moved) == 1 and moved[0].startswith(f"run-{RUN_ID}.")
            record = json.loads((quarantine / f"{moved[0]}.json").read_text())
            assert record["reason"] == "completion_not_recorded"
            assert record["original"] == f"run-{RUN_ID}.db"
            data = (quarantine / moved[0]).read_bytes()
            assert record["sha256"] == hashlib.sha256(data).hexdigest()
            assert len(data) == record["size"] and len(data) % 4096 == 0
        else:
            assert moved == []
    else:
        assert moved == []
        assert after == [f"run-{RUN_ID}.db"] and results == after[0]
        catalog = ResultsCatalog(runs_dir)
        with Session(fixture_engine()) as session:
            completed = session.get(DetectionRun, RUN_ID)
            assert completed is not None
            with catalog.open(completed) as opened:  # size and SHA-256 verified
                count = opened.connection.execute("SELECT count(*) FROM records").fetchone()
        assert count[0] == 6_000
    again = recover(settings)  # idempotent
    assert not again.deleted and not again.quarantined and not again.interrupted
    assert not again.moves_finished and again.audits_added == 0


QUARANTINE_POINTS = ["quarantine_after_record_written", "quarantine_after_link",
                     "quarantine_after_rename", "quarantine_after_record_filed"]


@pytest.mark.parametrize("point", QUARANTINE_POINTS)
def test_a_kill_during_a_quarantine_move_is_finished_once(
    point: str, migrated_db: Path, make_user: Callable[..., User],
) -> None:
    """A real process is killed during start-up recovery while it quarantines a published
    file. The next start-ups finish the move: one quarantined file, one record, one audit
    entry, the data intact, nothing left in runs/."""
    ana = make_user("ana", role="analyst")
    settings = config.get_settings()
    runs_dir = ensure_dirs(settings)
    with Session(fixture_engine()) as session:
        session.add(DetectionRun(
            id=RUN_ID, source="upload", status="failed", error_code="storage_limit_reached",
            filename="f.csv", file_sha256="f" * 64, file_bytes=1, allow_duplicate=False,
            rows_received=1, rows_scored=0, rows_rejected=0, has_ground_truth=False,
            model_version="x", attack_threshold=0.5, anomaly_threshold_percentile=95.0,
            created_by=ana.id, created_at=utc_now()))
        session.commit()
    original = runs_dir / f"run-{RUN_ID}.db"
    content = os.urandom(8 * 4096)
    original.write_bytes(content)
    sha = hashlib.sha256(content).hexdigest()
    child = subprocess.Popen([sys.executable, "-B", str(CHILD), point],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=dict(os.environ))
    assert child.stdout is not None and child.stderr is not None
    try:
        line = child.stdout.readline().strip()
        assert line == b"PAUSED", (line, child.stderr.read()[-3000:])
        child.kill()  # POSIX: SIGKILL, so the process gets no chance to clean up
        child.wait(timeout=30)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        child.stdout.close()
        child.stderr.close()
    quarantine = quarantine_dir_for(settings)
    print(point, "after the kill:", sorted(p.name for p in runs_dir.iterdir()),
          sorted(p.name for p in quarantine.iterdir()))
    for attempt in range(3):  # the next start-ups
        report = recover(settings)
        if attempt:
            assert not report.quarantined and not report.moves_finished
            assert report.audits_added == 0 and not report.deleted
        assert sorted(p.name for p in runs_dir.iterdir()) == ["quarantine"]
        contents = sorted(p.name for p in quarantine.iterdir())
        assert len(contents) == 2 and contents[1] == f"{contents[0]}.json", contents
        name = contents[0]
        assert hashlib.sha256((quarantine / name).read_bytes()).hexdigest() == sha
        assert os.stat(quarantine / name).st_nlink == 1
        record = json.loads((quarantine / f"{name}.json").read_text())
        assert record == {"original": original.name, "quarantine_name": name,
                          "size": len(content), "sha256": sha,
                          "reason": "completion_not_recorded"}
        with Session(fixture_engine()) as session:
            entries = list(session.scalars(select(AuditLog).where(
                AuditLog.action == "quarantine.moved")))
        assert [e.target_id for e in entries] == [name]  # exactly one entry
        assert entries[0].details is not None
        assert {k: entries[0].details[k] for k in record} == record
