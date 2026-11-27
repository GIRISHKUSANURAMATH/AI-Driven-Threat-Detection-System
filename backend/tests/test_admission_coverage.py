"""Stage B6 (D20): every main-database write is admitted, or a reviewed exception.

Static part: the source is parsed (AST, not grep) and every construct that can write
or commit is located. Each must be in its reviewed place:

* ``.commit()``: only ``storage/admission.py`` (the admitted transaction's COMMIT);
* raw ``BEGIN``/``COMMIT`` statements: admission and the operator commands (main
  database), the migration engine (``migrations/env.py``), and the results-file and
  capability-probe modules (separate files, never the main database);
* ``sqlite3.connect``: the operator commands (main database, reviewed exception),
  ``db/readonly.py`` (read-only), results files and the capability probe (other files);
* ``create_engine``: admission (its own unpooled writer) and ``db/session.py`` (the
  read-only application engine);
* ``register_exception``: only ``migrations/env.py`` (kind ``migration``);
* the write classes named at each call site are the ones in the matrix below.

Runtime part: driving the application through every write path, each COMMIT is seen
by the commit guard inside an admitted transaction of the expected class.
"""

from __future__ import annotations

import ast
import dataclasses
from collections import defaultdict
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import OTHER_PASSWORD, STRONG_PASSWORD, fixture_engine, synthetic_csv
from fastapi.testclient import TestClient

from threat_api import config
from threat_api.db.models import User
from threat_api.main import API_PREFIX, create_app
from threat_api.storage import admission

ROOT = Path(__file__).resolve().parents[1] / "threat_api"

ALLOWED_COMMIT = {"storage/admission.py"}
ALLOWED_RAW_TRANSACTION = {"storage/admission.py", "storage/operator_actions.py",
                           "migrations/env.py", "storage/results_file.py",
                           "storage/sqlite_caps.py"}
ALLOWED_CONNECT = {"storage/operator_actions.py", "db/readonly.py", "storage/results_file.py",
                   "storage/sqlite_caps.py"}
# db/readonly.py: offline reads only; every connection is mode=ro/immutable + query_only.
ALLOWED_ENGINE = {"storage/admission.py", "db/session.py", "db/readonly.py"}
ALLOWED_EXCEPTION_REGISTRATION = {"migrations/env.py"}

# The write-path matrix: (file, function) -> the classes it may name.
MATRIX: dict[tuple[str, str], set[str]] = {
    ("api/v1/runs.py", "_accept"): {"T1"},
    ("services/runs.py", "process_run"): {"T2", "T3"},
    ("services/runs.py", "mark_failed"): {"failed_run"},
    ("storage/recovery.py", "_finish_interrupted"): {"T3-interrupted"},
    ("services/alert_workflow.py", "_apply_admitted"): {"workflow"},
    ("services/auth.py", "_record_login_failure"): {"login_failure"},
    ("services/auth.py", "_complete_login"): {"login_success"},
    ("services/auth.py", "refresh"): {"refresh"},
    ("services/auth.py", "logout"): {"logout"},
    ("services/auth.py", "change_password"): {"audit_only", "login_failure", "password_change"},
    ("services/auth.py", "create_user"): {"create_admin"},
    ("services/auth.py", "update_account"): {"create_admin"},
    ("services/audit.py", "write"): {"audit_only"},
}
AUDIT_ONLY_CALLERS = {  # each calls services.audit.write / write_or_log (class audit_only)
    ("api/deps.py", "dependency"), ("api/v1/detections.py", "record"),
    ("api/v1/runs.py", "export_run"), ("services/runs.py", "audit_refused_upload"),
    ("storage/recovery.py", "_audit"),
}


def sources() -> Iterator[tuple[str, ast.AST, str]]:
    for path in sorted(ROOT.rglob("*.py")):
        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        text = path.read_text(encoding="utf-8")
        yield rel, ast.parse(text), text


def calls(tree: ast.AST) -> Iterator[tuple[ast.Call, str | None]]:
    """Every call with the name of the function it is in."""
    def walk(node: ast.AST, function: str | None) -> Iterator[tuple[ast.Call, str | None]]:
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef) \
                else function
            if isinstance(child, ast.Call):
                yield child, function
            yield from walk(child, name)
    yield from walk(tree, None)


def attr(call: ast.Call) -> str | None:
    f = call.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return None


def first_str(call: ast.Call, index: int = 0) -> str | None:
    if len(call.args) > index and isinstance(call.args[index], ast.Constant) and \
            isinstance(call.args[index].value, str):  # type: ignore[attr-defined]
        return str(call.args[index].value)  # type: ignore[attr-defined]
    return None


def test_commit_calls_only_inside_admission() -> None:
    found = {(rel, fn) for rel, tree, _ in sources() for call, fn in calls(tree)
             if attr(call) == "commit"}
    assert {rel for rel, _ in found} <= ALLOWED_COMMIT, found


def test_raw_transaction_statements_only_in_reviewed_modules() -> None:
    bad = set()
    for rel, tree, _ in sources():
        for call, fn in calls(tree):
            if attr(call) in ("execute", "exec_driver_sql"):
                sql = (first_str(call) or "").strip().upper()
                if sql.startswith(("BEGIN", "COMMIT", "END", "SAVEPOINT", "RELEASE")) and \
                        rel not in ALLOWED_RAW_TRANSACTION:
                    bad.add((rel, fn, sql))
    assert not bad, bad


def test_sqlite_connections_and_engines_only_in_reviewed_modules() -> None:
    connects, engines, registrations = set(), set(), set()
    for rel, tree, _ in sources():
        for call, _fn in calls(tree):
            name = attr(call)
            if name == "connect" and isinstance(call.func, ast.Attribute) and \
                    isinstance(call.func.value, ast.Name) and call.func.value.id == "sqlite3":
                connects.add(rel)
            if name == "create_engine":
                engines.add(rel)
            if name == "register_exception" and rel != "storage/admission.py":
                registrations.add(rel)
    assert connects <= ALLOWED_CONNECT, connects - ALLOWED_CONNECT
    assert engines <= ALLOWED_ENGINE, engines - ALLOWED_ENGINE
    assert registrations == ALLOWED_EXCEPTION_REGISTRATION, registrations


def test_every_named_write_class_is_in_the_matrix() -> None:
    named: dict[tuple[str, str], set[str]] = defaultdict(set)
    audit_callers = set()
    for rel, tree, _ in sources():
        for call, fn in calls(tree):
            name = attr(call)
            if name in ("_write", "write") and isinstance(call.func, ast.Name | ast.Attribute):
                cls = first_str(call, 1)
                target = call.func.value.id if isinstance(call.func, ast.Attribute) and \
                    isinstance(call.func.value, ast.Name) else None
                if cls is not None and (name == "_write" or target == "admission"):
                    named[(rel, fn or "")].add(cls)
                if target == "audit":
                    audit_callers.add((rel, fn or ""))
            if name == "write_or_log":
                audit_callers.add((rel, fn or ""))
            if name == "limited_transaction" and first_str(call, 1):
                named[(rel, fn or "")].add(str(first_str(call, 1)))
    assert dict(named) == MATRIX
    assert audit_callers == AUDIT_ONLY_CALLERS


def test_no_retired_or_bypass_helpers_remain() -> None:
    for rel, _tree, text in sources():
        assert "immediate_transaction(" not in text or rel == "db/immediate.py", rel
        assert "set_authorizer(None" not in text, rel
        assert "foreign_keys=OFF" not in text.replace(" ", ""), rel


def test_tests_register_only_the_test_fixture_exception() -> None:
    tests = Path(__file__).parent
    for path in tests.glob("*.py"):
        for call, _fn in calls(ast.parse(path.read_text(encoding="utf-8"))):
            if attr(call) == "register_exception":
                kind = first_str(call, 1)
                # test_admission.py also checks that an unknown kind is refused
                assert kind == "test-fixture" or (path.name, kind) == (
                    "test_admission.py", "maintenance"), (path.name, kind)


# --- runtime: every write path, seen at COMMIT ---------------------------------------


@pytest.fixture()
def observed(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    seen: list[str] = []
    real = admission._guard

    def watch(conn: Any) -> None:
        real(conn)  # raises outside admission (and the test fails)
        kind = admission.exception_kind(conn.engine)
        seen.append(admission.active_class() or f"exception:{kind}")

    from sqlalchemy import event
    from sqlalchemy.engine import Engine

    event.remove(Engine, "commit", real)
    event.listen(Engine, "commit", watch)
    yield seen
    event.remove(Engine, "commit", watch)
    event.listen(Engine, "commit", real)


def _forced(monkeypatch: pytest.MonkeyPatch) -> None:
    from threat_api.services import runs as runs_service

    real = runs_service.detect_frame

    def scored(provider: Any, chunk: Any, ids: Any, reliability: Any) -> Any:
        d = real(provider, chunk, ids, reliability)
        results = [dataclasses.replace(r, attack_score=0.999, verdict="attack")
                   if dataclasses.is_dataclass(r) else r.model_copy(
                       update={"attack_score": 0.999, "verdict": "attack"})
                   for r in d.results]
        return dataclasses.replace(d, results=results)

    monkeypatch.setattr(runs_service, "detect_frame", scored)


def test_every_write_path_commits_inside_its_admitted_class(
        use_model_tree: Path, make_user: Callable[..., User], observed: list[str],
        monkeypatch: pytest.MonkeyPatch) -> None:
    from threat_api.db.migrate import upgrade_to_head

    _forced(monkeypatch)
    upgrade_to_head(config.get_settings().database_url)
    observed.clear()
    for name, role in (("ada", "admin"), ("ana", "analyst"), ("vic", "viewer")):
        make_user(name, role=role)
    assert observed == ["create_admin"] * 3
    observed.clear()
    login = f"{API_PREFIX}/auth/login"
    with TestClient(create_app()) as client:
        def sign_in(user: str, password: str = STRONG_PASSWORD) -> Any:
            return client.post(login, data={"username": user, "password": password})

        sign_in("ana", "Wrong-Password-123")
        sign_in("nobody")
        r = sign_in("ana")
        token = {"Authorization": f"Bearer {r.json()['access_token']}"}
        cookie = client.cookies.get("threat_refresh") or ""
        client.post(f"{API_PREFIX}/auth/refresh")
        old = client.cookies.get("threat_refresh")
        client.cookies.set("threat_refresh", cookie)
        client.post(f"{API_PREFIX}/auth/refresh")  # reuse of a rotated token
        if old:
            client.cookies.set("threat_refresh", old)
        vic = {"Authorization": f"Bearer {sign_in('vic').json()['access_token']}"}
        client.post(f"{API_PREFIX}/detections/runs", headers=vic,
                    files={"file": ("f.csv", b"x", "text/csv")})  # authz.denied
        token = {"Authorization": f"Bearer {sign_in('ana').json()['access_token']}"}
        response = client.post(f"{API_PREFIX}/detections/runs", headers=token,
                               files={"file": ("f.csv", synthetic_csv(60, seed=2), "text/csv")})
        assert response.status_code == 202, response.text
        assert client.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]
        run_id = response.json()["id"]
        client.post(f"{API_PREFIX}/detections/runs", headers=token,
                    files={"file": ("f.csv", b"not,a,valid\nfile", "text/csv")})  # refused upload
        client.get(f"{API_PREFIX}/detections/runs/{run_id}/export.csv", headers=token)
        alerts = client.get(f"{API_PREFIX}/detections/runs/{run_id}/alerts", headers=token).json()
        client.post(f"{API_PREFIX}/alerts/{alerts['items'][0]['id']}/actions", headers=token,
                    json={"action": "acknowledge", "row_version": 1})
        client.post(f"{API_PREFIX}/auth/change-password", headers=token,
                    json={"current_password": "Wrong-Password-1", "new_password": OTHER_PASSWORD})
        client.post(f"{API_PREFIX}/auth/change-password", headers=token,
                    json={"current_password": STRONG_PASSWORD, "new_password": "short"})
        client.post(f"{API_PREFIX}/auth/change-password", headers=token,
                    json={"current_password": STRONG_PASSWORD, "new_password": OTHER_PASSWORD})
        client.post(f"{API_PREFIX}/auth/logout")
    expected = {"login_failure", "login_success", "refresh", "audit_only", "T1", "T2", "T3",
                "workflow", "password_change", "logout"}
    assert expected <= set(observed), (expected - set(observed), observed)
    assert not [o for o in observed if o.startswith("exception:")]  # no exception path used


def test_failed_and_interrupted_runs_use_their_own_classes(
        use_model_tree: Path, make_user: Callable[..., User], observed: list[str],
        monkeypatch: pytest.MonkeyPatch) -> None:
    from threat_api.core.errors import AppError
    from threat_api.services import runs as runs_service
    from threat_api.storage.recovery import recover

    make_user("ana", role="analyst")

    class Broken(AppError):
        def __init__(self) -> None:
            super().__init__(503, "model_unavailable", "gone")

    def broken(*_a: Any, **_k: Any) -> Any:
        raise Broken()

    monkeypatch.setattr(runs_service, "detect_frame", broken)
    with TestClient(create_app()) as client:
        r = client.post(f"{API_PREFIX}/auth/login",
                        data={"username": "ana", "password": STRONG_PASSWORD})
        token = {"Authorization": f"Bearer {r.json()['access_token']}"}
        observed.clear()
        response = client.post(f"{API_PREFIX}/detections/runs", headers=token,
                               files={"file": ("f.csv", synthetic_csv(40), "text/csv")})
        assert client.app.state.run_worker.wait_idle(60)  # type: ignore[attr-defined]
        assert response.status_code == 202
    assert observed[:3] == ["T1", "T2", "failed_run"]
    with fixture_engine().begin() as connection:  # a run left running by a crash
        connection.exec_driver_sql(
            "UPDATE detection_runs SET status = 'running', error_code = NULL, "
            "finished_at = NULL")
    observed.clear()
    recover(config.get_settings())
    assert "T3_interrupted" in observed
