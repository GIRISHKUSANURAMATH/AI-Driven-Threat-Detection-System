"""The evaluation gate: make a trained candidate the active model.

    python -m threat_ml.promote --version 20261201-101500-xgboost              (dry run)
    python -m threat_ml.promote --version 20261201-101500-xgboost --confirm --reason "..."

Training never changes the active model: it saves ``models/<version>/`` and its reports
in ``reports/candidates/<version>/``. This command compares the candidate with the
active model and changes ``models/current.json`` only when every check passes AND
``--confirm`` is given. Nothing is deleted: the active model's folder stays, and its
reports are kept in ``reports/history/<old version>/``.

The checks (fixed; documented in docs/ML_EVALUATION.md):

1. the candidate's bundle, metadata and reports exist and describe the same version;
2. it was trained on UNSW-NB15 (not synthetic data) and evaluated on the SAME test
   file as the active model (identical SHA-256), so the numbers are comparable;
3. the report holds per-class metrics and a confusion matrix for the test partition;
4. compared with the active model, on that test partition (binary metrics at each
   model's validation-tuned threshold):
   * binary recall drops by at most 0.5 percentage points,
   * the binary false-positive rate does not increase,
   * the 10-class macro-F1 does not decrease.

Without an active model (first installation) only checks 1-3 apply.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import Paths
from .registry import BUNDLE_FILE, METADATA_FILE, POINTER_FILE

RECALL_TOLERANCE = 0.005
REPORT_FILES = ("model_evaluation.json", "model_comparison.md", "dataset_report.json")


@dataclass
class GateResult:
    passed: bool
    checks: list[tuple[str, bool, str]] = field(default_factory=list)
    candidate: dict[str, float] = field(default_factory=dict)
    baseline: dict[str, float] | None = None

    def add(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append((name, ok, detail))
        self.passed = self.passed and ok


def _read_json(path: Path) -> dict[str, Any]:
    return dict(json.loads(path.read_text(encoding="utf-8")))


def headline(evaluation: dict[str, Any]) -> dict[str, float]:
    """The selected model's test metrics used by the gate."""
    selected = evaluation["selected_model"]
    test = evaluation["candidates"][selected]["test"]
    binary = test["binary_at_tuned_threshold"]
    return {
        "macro_f1": float(test["multiclass"]["macro_f1"]),
        "accuracy": float(test["multiclass"]["accuracy"]),
        "recall": float(binary["recall"]),
        "false_positive_rate": float(binary["false_positive_rate"]),
        "f1": float(binary["f1"]),
        "roc_auc": float(binary["roc_auc"]),
        "threshold": float(binary["threshold"]),
    }


def _test_file(metadata: dict[str, Any]) -> tuple[str, str] | None:
    for name, info in (metadata.get("source_files") or {}).items():
        if "test" in name.lower() and isinstance(info, dict) and info.get("sha256"):
            return str(name), str(info["sha256"])
    return None


def check(models_dir: Path, reports_dir: Path, version: str) -> GateResult:
    result = GateResult(passed=True)
    bundle = models_dir / version / BUNDLE_FILE
    metadata_path = models_dir / version / METADATA_FILE
    candidate_reports = reports_dir / "candidates" / version
    evaluation_path = candidate_reports / "model_evaluation.json"
    present = bundle.is_file() and metadata_path.is_file() and evaluation_path.is_file()
    result.add("candidate files", present,
               f"{bundle}, {metadata_path}, {evaluation_path}" if present else
               f"missing one of {bundle}, {metadata_path}, {evaluation_path}")
    if not present:
        return result
    metadata = _read_json(metadata_path)
    evaluation = _read_json(evaluation_path)
    same = metadata.get("version") == version == evaluation.get("model_version")
    result.add("versions agree", same, f"metadata {metadata.get('version')}, report "
               f"{evaluation.get('model_version')}")
    real = metadata.get("data_source") == "unsw-nb15"
    result.add("trained on UNSW-NB15", real, f"data source: {metadata.get('data_source')}")
    selected = evaluation.get("selected_model")
    test = (evaluation.get("candidates", {}).get(selected, {}) or {}).get("test", {})
    multiclass = test.get("multiclass", {}) if isinstance(test, dict) else {}
    complete = bool(multiclass.get("per_class")) and bool(multiclass.get("confusion_matrix"))
    result.add("per-class metrics and confusion matrix", complete,
               "present" if complete else "missing from the candidate report")
    if not (same and complete):
        return result
    result.candidate = headline(evaluation)

    pointer = models_dir / POINTER_FILE
    if not pointer.is_file():
        result.add("baseline", True, "no active model: first promotion (checks 1-3 only)")
        return result
    active = str(_read_json(pointer)["version"])
    if active == version:
        result.add("not already active", False, f"{version} is already the active model")
        return result
    base_metadata = _read_json(models_dir / active / METADATA_FILE)
    base_evaluation = _read_json(reports_dir / "model_evaluation.json")
    if base_evaluation.get("model_version") != active:
        result.add("baseline report", False, "reports/model_evaluation.json does not describe "
                   f"the active model {active}")
        return result
    a, b = _test_file(metadata), _test_file(base_metadata)
    comparable = a is not None and b is not None and a[1] == b[1]
    result.add("same test file", comparable,
               f"candidate {a}, active {b}" if not comparable else f"{a[0] if a else ''} "
               f"sha256 {a[1][:16] if a else ''}...")
    result.baseline = headline(base_evaluation)
    c, base = result.candidate, result.baseline
    result.add("binary recall", c["recall"] >= base["recall"] - RECALL_TOLERANCE,
               f"{c['recall']:.4f} vs {base['recall']:.4f} (may drop at most "
               f"{RECALL_TOLERANCE:.3f})")
    fpr, base_fpr = c["false_positive_rate"], base["false_positive_rate"]
    result.add("binary false-positive rate", fpr <= base_fpr,
               f"{fpr:.4f} vs {base_fpr:.4f} (must not rise)")
    result.add("10-class macro-F1", c["macro_f1"] >= base["macro_f1"],
               f"{c['macro_f1']:.4f} vs {base['macro_f1']:.4f} (must not fall)")
    return result


def promote(models_dir: Path, reports_dir: Path, version: str, *, reason: str) -> Path:
    """Apply a passed gate: keep the old reports, copy the candidate's, switch the pointer."""
    pointer = models_dir / POINTER_FILE
    old = str(_read_json(pointer)["version"]) if pointer.is_file() else None
    if old is not None:
        history = reports_dir / "history" / old
        if history.exists():
            history = history.with_name(f"{old}-{datetime.now(UTC):%Y%m%d-%H%M%S}")
        history.mkdir(parents=True)
        for name in REPORT_FILES:
            if (reports_dir / name).is_file():
                shutil.copy2(reports_dir / name, history / name)
    for name in REPORT_FILES:
        source = reports_dir / "candidates" / version / name
        if source.is_file():
            temp = reports_dir / f".{name}.tmp"
            shutil.copy2(source, temp)
            os.replace(temp, reports_dir / name)
    temp = models_dir / f".{POINTER_FILE}.tmp"
    temp.write_text(json.dumps({"version": version}, indent=2), encoding="utf-8")
    os.replace(temp, pointer)
    log = reports_dir / "promotions.log"
    entry = {"at_utc": datetime.now(UTC).isoformat(timespec="seconds"), "from": old,
             "to": version, "by": getpass.getuser(), "reason": reason}
    with log.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    return pointer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m threat_ml.promote",
                                     description="Make a trained candidate the active model "
                                     "(evaluation gate).")
    parser.add_argument("--version", required=True)
    parser.add_argument("--confirm", action="store_true",
                        help="apply the change (without it: compare only)")
    parser.add_argument("--reason", default="", help="why (recorded in reports/promotions.log)")
    args = parser.parse_args(argv)
    paths = Paths()
    result = check(paths.models, paths.reports, args.version)
    for name, ok, detail in result.checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    if result.baseline is not None:
        print(f"{'metric':<22}{'candidate':>12}{'active':>12}")
        for key in ("recall", "false_positive_rate", "f1", "roc_auc", "macro_f1", "accuracy"):
            print(f"{key:<22}{result.candidate[key]:>12.4f}{result.baseline[key]:>12.4f}")
    if not result.passed:
        print("GATE FAILED: the active model is unchanged.")
        return 1
    if not args.confirm:
        print("GATE PASSED (dry run): nothing changed. The server must be restarted after a "
              "real promotion. Rerun with --confirm --reason \"...\" to apply.")
        return 0
    if not args.reason.strip():
        print("Refused: --reason is required with --confirm. Nothing changed.")
        return 1
    promote(paths.models, paths.reports, args.version, reason=args.reason.strip())
    print(f"PROMOTED: {args.version} is the active model. Restart the server to load it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
