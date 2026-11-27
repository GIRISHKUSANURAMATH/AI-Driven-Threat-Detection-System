# Data

Raw datasets are not part of this project and must not be committed.

## UNSW-NB15 (primary dataset)

- Official page: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- Follow the download link on that page, open `CSV Files` > `Training and Testing Sets`,
  and download `UNSW_NB15_training-set.csv` (175,341 rows) and
  `UNSW_NB15_testing-set.csv` (82,332 rows).
- Place both files in `data/raw/`.

Terms: free use for academic research purposes is granted in perpetuity. On commercial
use the two official sources differ: the UNSWorks dataset record says it is "strictly
prohibited"; the project page says it "should be agreed by the authors". This project
uses the data for academic research only. Neither source grants redistribution, so this
project ships no rows of the dataset; tests use generated data. The main `README.md`
(*Data and licence notes*) quotes both sources and lists the five papers the project page
asks users to cite.

Check the files without training:

    .venv\Scripts\python.exe -m threat_ml.train --check-only

## Measured characteristics of the partition files

From `reports/dataset_report.json`, the dataset report of the active model. A
`--check-only` run writes the same report to `reports/candidates/check-<time>/`.

- Both files: 45 columns, no missing cells, no negative or infinite numeric values.
- Training file: 67,601 of 175,341 rows are exact repeats once `id` is ignored. They are
  removed, leaving a training pool of 107,740 rows. The testing file is used as published.
- 8,472 rows of the training pool (1,772 groups) have identical features but different
  attack categories. They are kept with their original labels, and each group is kept on
  one side of the training/validation split.
- `is_ftp_login` is documented as a binary flag but also holds 2 and 4 (training: 0, 1, 2, 4;
  testing: 0, 1, 2). It is used unchanged as a numeric feature.

## Test-set isolation

- Training and validation data are built from the training file alone. No row is added,
  removed or reweighted because of anything in the testing file.
- The two published files overlap. "Feature-identical" below means equal across the model's
  input columns (`schema.MODEL_FEATURES`); `id`, the labels and the excluded columns
  `stcpb`/`dtcpb` are not compared. With seed 42:

  | Compared with | Shared feature groups | Rows matched on that side | Test rows matched |
  |---|---|---|---|
  | Training split (`train_fit`, fitted on) | 1,040 | 1,400 | 6,889 (8.37%) |
  | Validation split (never fitted on) | 263 | 323 | 1,653 (2.01%) |
  | Either | 1,303 | 1,723 | 8,542 (10.38%) |

- The overlap is reported, not corrected. Two test evaluations are produced:
  the primary one on all 82,332 published test rows, and a diagnostic one on the 75,443
  test rows with no feature-identical row in `train_fit`. The diagnostic subset is not a
  replacement benchmark.

## Label-conflict ceilings

Feature-identical rows get the same prediction from any deterministic model, so rows that
share features but carry different labels cap the achievable accuracy. Measured on the
published test file:

| Rows | Count | 10-class accuracy ceiling | Attack-vs-benign ceiling |
|---|---|---|---|
| All test rows | 82,332 | 93.60% | 99.99% |
| Test rows with a feature-identical row in `train_fit` | 6,889 | 73.12% | 99.97% |
| Test rows with no such row | 75,443 | 95.47% | 99.99% |

8,809 test rows (10.7%) sit in feature groups carrying more than one attack category,
including 91.4% of Analysis, 90.2% of Backdoor and 69.2% of DoS rows. These figures are
written to `reports/dataset_report.json` on every run and are properties of the dataset,
not model results.

## Known limitation: repeat counts are discarded

Removing duplicate training rows also removes how often each row occurred. Where identical
features carry several attack categories, the model cannot tell which label was the usual
one. Weighting rows by their repeat count might help; it has not been tried and is left as
a separate experiment.

## Experiment outputs

`scripts\run_experiments.ps1` runs the Round 1 controlled experiments (seven XGBoost fits:
E0 baseline, E1 no class weights, E2 full class weights, E3 repeat-count weights,
E4 repeat-count x class weights, E7 TTL features removed, E9 binary classifier).

Each run writes to a new folder `reports/experiments/round1-<timestamp>/` and nowhere else:

| File | Written | Contents |
|---|---|---|
| `plan.json` | Before any fit | Training file hash, seed, every variant's definition. Nothing about the test file |
| `selection.json` | After validation, before the test file is opened | Validation results, thresholds, weight hashes, the selected variant |
| `results.json`, `results.md` | After the test file is evaluated | Test file hash and all seven variants' results |
| `experiment.log` | During the run | Progress log. Kept locally; not included in the repository |
| `baseline_gate.json` | Only if E0 does not reproduce the stored baseline | The mismatches; the run stops there |

Rules the round follows:

- Fitting and training weights use the training split only; early stopping, thresholds and
  selection use the validation split only; the test file is evaluated last.
- Only E0-E4 can be selected. E7 is diagnostic only and E9 is a separate track.
- The frequency-weighted validation score is report-only.
- No model is saved or activated. `models/`, the baseline reports and `logs/train.log` are
  never written.
- The hypotheses were formed after inspecting test-set results of the first model, so the
  round's test results are not a blind confirmation. `results.md` says so at the top.
