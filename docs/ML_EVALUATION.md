# ML evaluation

The active model is `20261112-095831-xgboost` (`models\current.json`). It is a
**provisional research model**: useful for exercising the pipeline and triage workflow
on public data, not a production-validated intrusion detector. Every figure below is
copied from `reports\model_evaluation.json` and `reports\model_comparison.md`, which were
produced by the training run and have not been changed since.

## Data and procedure

* **Data.** UNSW-NB15, the published training and testing partition files
  (`UNSW_NB15_training-set.csv`, SHA-256 `bec7dd5e…48fa`; `UNSW_NB15_testing-set.csv`,
  SHA-256 `734fe664…c559`), recorded in the model's metadata. The raw files are not
  redistributed (`data\README.md`).
* **Splits.**
  * train_fit has 86,206 rows and validation 21,534 rows, both from the training file.
    No validation row has a feature-identical twin in train_fit.
  * The test set is the full published test file: 82,332 rows.
  * The test set is used only for the final report: model selection uses validation
    macro-F1, and the attack threshold is tuned on validation.
* **Candidates.** Logistic regression, random forest and XGBoost, plus an Isolation
  Forest anomaly detector fitted on benign training flows only.
* **Leakage diagnostics** are reported separately, not as the benchmark.
  * 6,889 test rows have a feature-identical row in train_fit.
  * On the 75,443 test rows without one, results are close to the primary ones.
  * Label conflicts between feature-identical rows set an upper bound on any model's
    accuracy; the report lists these ceilings.

## Results on the published test partition (82,332 rows)

| Metric | XGBoost (active) | Random forest | Logistic regression |
|---|---|---|---|
| 10-class accuracy | 71.88% | 71.76% | 61.30% |
| 10-class macro-F1 | 52.62% | 50.72% | 34.82% |
| Binary recall (attacks detected) | 98.06% | 98.27% | 98.69% |
| Binary false-positive rate | **27.83%** | 25.97% | 40.00% |
| Binary F1 | 88.83% | 89.56% | 85.32% |
| ROC-AUC | 0.9817 | 0.9818 | 0.9576 |
| Threshold (tuned on validation) | 0.5955 | 0.6080 | 0.7427 |

XGBoost binary confusion at its threshold: TP 44,453, FN 879, FP 10,296, TN 26,704.

**Per class (XGBoost, test).** Generic, Reconnaissance, Normal and Exploits are
recognised well (F1 98.5%, 86.3%, 80.5%, 70.8%). Analysis (9.7%), Backdoor (10.5%) and
DoS (22.5%) are not. The dashboard marks Analysis and Backdoor "low reliability"
(validation precision below 0.5). The full table and confusion matrix are on the
dashboard's Model page and in `reports\model_comparison.md`.

## Known weaknesses of the dataset

These are properties of UNSW-NB15 itself, measured by this project's reports
(`reports\dataset_report.json`, `reports\model_evaluation.json`):
* **Lab traffic.** The flows were generated in a testbed (Moustafa & Slay, MilCIS 2015),
  not captured on a production network, and the data dates from 2015.
* **Duplicates.** 67,601 of the training file's 175,341 rows are exact repeats. In the
  test file, most rows of some classes repeat a feature combination: Generic has
  18,871 rows but 3,640 distinct ones; Backdoor 583 but 70; DoS 4,089 but 1,315.
  Headline scores therefore weight a few repeated patterns heavily.
* **Conflicting labels.** 8,472 training rows (1,772 groups) have identical features
  but different attack categories, which caps any model's achievable accuracy.
* **Imbalance.** Normal (37,000) and Generic (18,871) dominate the test file; Worms has
  44 rows, Shellcode 378, Backdoor 583 and Analysis 677. Results for the small classes
  rest on few examples.
* **Different partitions.** The published training and testing files have different
  class mixes, so validation figures (from the training file) and test figures differ.

## What this means

* **False positives.** About 28% of normal test flows are flagged as attacks. On
  ordinary traffic most alerts would be false positives. The alert policy (attack
  verdict with score ≥ 0.95, grouped) reduces the volume but does not fix the model.
* **Measurement scope.** These are offline measurements on one lab dataset. They say
  nothing about performance on your network, other traffic mixes, encrypted traffic,
  or attacks absent from UNSW-NB15.
* **Category coverage.** The model only knows the nine UNSW-NB15 attack categories
  (Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode,
  Worms). It cannot name anything else.
* **Synthetic tests.** Tests that run on synthetic data check code behaviour; they are
  not detection results.
* **Round 1 experiments** (`reports\experiments\round1-20261112-144814\`) did not produce
  a model that passed the baseline gate, so E0 (this model) stayed active.

## Changing the active model: the evaluation gate

Training never replaces the active model.

```powershell
# 1. Train a candidate (writes models\<version>\ and reports\candidates\<version>\ only)
powershell -ExecutionPolicy Bypass -File scripts\train_models.ps1
# 2. Compare it with the active model (dry run: changes nothing)
.venv\Scripts\python.exe -m threat_ml.promote --version <version>
# 3. Only if every check passes, and you decide to:
.venv\Scripts\python.exe -m threat_ml.promote --version <version> --confirm --reason "why"
# 4. Restart the server
```

**The gate.** Every check must pass:

1. The candidate's bundle, metadata and reports exist and agree on the version.
2. It was trained on UNSW-NB15, not synthetic data.
3. Its report holds per-class metrics and a confusion matrix.
4. It was evaluated on the same test file as the active model (identical SHA-256).
5. Compared with the active model on that test partition:
   * binary recall drops by at most 0.5 percentage points;
   * the binary false-positive rate does not rise;
   * 10-class macro-F1 does not fall.

**Promotion.**
* It keeps the previous model folder.
* It copies the previous reports to `reports\history\<old version>\`.
* It copies the candidate's reports into `reports\`, switches `current.json` atomically,
  and appends a line to `reports\promotions.log`.

The server verifies the model's digest when it loads it.

**Threshold choice.** The attack threshold is the one that maximises binary F1 on the
validation split (`threat_ml.evaluate.best_f1_threshold`); it is never tuned on the
test partition. The model itself is chosen by validation macro-F1 (`selection_rule`). A
candidate brings its own threshold. The gate compares each model at its own threshold.

## Reproducing

* `scripts\train_models.ps1` retrains from the same files with the fixed configuration
  in the model's metadata (`config`).
* The software versions are recorded under `environment`.
* A re-run is not guaranteed to reproduce every figure bit for bit (for example with
  different library versions). The gate compares the stored reports, not a re-run.
