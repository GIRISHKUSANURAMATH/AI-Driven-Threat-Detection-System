# Experiment round1: results

> DISCLOSURE: the hypotheses tested in this round were formed after inspecting the first model's confusion matrices on the published test partition and the benign traffic in that partition. The test results below are therefore not a blind confirmation. Models were selected on validation data only, the selection was frozen before the test partition was opened, and every predefined variant is reported, including those that did not help.

- Baseline gate: **passed**
- Selected on validation: **E2** (frozen in `selection.json`, sha256 `eb88766635b7abcb...`, before the test file was opened)
- Test file: `UNSW_NB15_testing-set.csv`, sha256 `734fe6642edf758f...`, 82332 rows
- All seven predefined variants are reported below.

## Validation (decisions are made here)

| ID | Variant | Eligible | Rounds | Macro F1 (selection metric) | Attack recall | FPR | Macro F1, frequency-weighted (report only) |
|---|---|---|---|---|---|---|---|
| E0 | Baseline: current dampened class weights | yes | 248 | 64.67% | 95.96% | 8.58% | 58.48% |
| E1 | No class weights | yes | 223 | 62.72% | 95.73% | 7.87% | 57.28% |
| E2 (selected) | Full inverse-frequency class weights | yes | 480 | 65.33% | 96.47% | 9.25% | 59.18% |
| E3 | Repeat-count weights | yes | 303 | 60.17% | 96.47% | 9.06% | 61.72% |
| E4 | Repeat-count x current class weights (exploratory) | yes | 367 | 62.48% | 95.84% | 8.24% | 63.97% |
| E7 | TTL features removed (diagnostic only) | no | 305 | 62.88% | 96.60% | 9.23% | 57.19% |
| E9 | Direct attack-vs-benign classifier (separate track) | no | 263 | n/a | 95.97% | 8.90% | n/a |

## Test partition, 10-class (primary evaluation, all published rows)

| ID | Accuracy | Macro F1 | Weighted F1 | DoS F1 | Analysis F1 | Backdoor F1 | Normal recall |
|---|---|---|---|---|---|---|---|
| E0 | 71.88% | 52.62% | 76.38% | 22.47% | 9.67% | 10.52% | 68.54% |
| E1 | 75.00% | 52.14% | 77.91% | 20.42% | 8.82% | 5.91% | 75.51% |
| E2 | 70.11% | 53.13% | 75.10% | 23.96% | 9.88% | 9.58% | 64.64% |
| E3 | 76.07% | 51.53% | 78.00% | 20.50% | 5.78% | 4.52% | 75.45% |
| E4 | 73.11% | 53.57% | 76.96% | 37.88% | 5.75% | 8.50% | 68.87% |
| E7 | 71.60% | 50.59% | 75.91% | 17.92% | 9.94% | 10.10% | 69.07% |

## Test partition, attack vs benign (threshold tuned on validation)

| ID | Threshold | Precision | Recall | F1 | FPR | FNR | ROC-AUC |
|---|---|---|---|---|---|---|---|
| E0 | 0.5955 | 81.19% | 98.06% | 88.83% | 27.83% | 1.94% | 0.981703 |
| E1 | 0.4874 | 81.99% | 98.11% | 89.33% | 26.40% | 1.89% | 0.982547 |
| E2 | 0.6585 | 80.09% | 98.09% | 88.18% | 29.87% | 1.91% | 0.979779 |
| E3 | 0.4472 | 80.91% | 98.43% | 88.81% | 28.45% | 1.57% | 0.98205 |
| E4 | 0.5939 | 81.18% | 98.04% | 88.82% | 27.84% | 1.96% | 0.980902 |
| E7 | 0.5551 | 80.23% | 97.84% | 88.16% | 29.54% | 2.16% | 0.978874 |
| E9 | 0.4658 | 81.18% | 98.56% | 89.03% | 28.00% | 1.44% | 0.98342 |

## Diagnostic subset: test rows with no feature-identical row in train_fit

> DIAGNOSTIC SUBSET - not a replacement benchmark. 75443 rows scored, 6889 excluded.

| ID | Macro F1 (present classes) | Attack precision | Attack recall | FPR |
|---|---|---|---|---|
| E0 | 55.27% | 79.68% | 97.81% | 27.55% |
| E1 | 54.56% | 80.56% | 97.86% | 26.08% |
| E2 | 55.69% | 78.49% | 97.85% | 29.62% |
| E3 | 53.40% | 79.36% | 98.23% | 28.22% |
| E4 | 55.23% | 79.65% | 97.79% | 27.60% |
| E7 | 53.02% | 78.63% | 97.56% | 29.28% |
| E9 | n/a | 79.66% | 98.38% | 27.74% |

## Diagnostic subset: distinct test feature rows

> DIAGNOSTIC SUBSET - not a replacement benchmark. 53946 rows scored, 28386 excluded.

| ID | Macro F1 (present classes) | Attack precision | Attack recall | FPR |
|---|---|---|---|---|
| E0 | 57.73% | 67.35% | 96.29% | 26.95% |
| E1 | 57.63% | 68.53% | 96.26% | 25.52% |
| E2 | 57.75% | 65.70% | 96.30% | 29.03% |
| E3 | 56.83% | 66.94% | 96.92% | 27.63% |
| E4 | 56.72% | 67.23% | 96.14% | 27.06% |
| E7 | 55.31% | 65.88% | 95.71% | 28.61% |
| E9 | n/a | 67.44% | 97.16% | 27.09% |

## E7: TTL features removed (diagnostic only)

> E7 is DIAGNOSTIC ONLY. It cannot be selected. Validation data share the training file's TTL distribution, so validation cannot judge this variant, and choosing it because of its test result would turn the test partition into a tuning set.

- Raw input features: 40 in E0, 37 in E7 (removed: sttl, dttl, ct_state_ttl).
- Transformed model input columns: 59 in E0, 56 in E7.

## E9: direct attack-vs-benign classifier (separate track)

> E9 is a SEPARATE TRACK. It predicts attack versus benign only, so it is not comparable on the 10-class metric and cannot be selected in this round.

## Training weights

| ID | Scheme summary | Max weight | Effective sample size | Weight in conflicting groups |
|---|---|---|---|---|
| E0 | Baseline: current dampened class weights | 11.522531 | 55418.9 | 14.94% |
| E1 | No class weights | 1.0 | 86206.0 | 7.88% |
| E2 | Full inverse-frequency class weights | 85.352475 | 7352.7 | 23.20% |
| E3 | Repeat-count weights | 255.094621 | 12526.1 | 17.60% |
| E4 | Repeat-count x current class weights (exploratory) | 302.579813 | 6184.4 | 21.84% |
| E7 | TTL features removed (diagnostic only) | 11.522531 | 55418.9 | 14.94% |
| E9 | Direct attack-vs-benign classifier (separate track) | 1.0 | 86206.0 | 7.88% |
