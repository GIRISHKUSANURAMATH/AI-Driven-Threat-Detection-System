# Model comparison

- Model version: `20261112-095831-xgboost`
- Data source: **unsw-nb15**
- Selected model: **xgboost** (highest validation macro_f1)
- Rows: {'train_fit_rows': 86206, 'validation_rows': 21534, 'test_rows': 82332, 'validation_rows_with_feature_twin_in_train_fit': 0}

## Independent test set, 10-class

| Model | Accuracy | Macro P | Macro R | Macro F1 | Weighted F1 | Train s | ms/1k flows |
|---|---|---|---|---|---|---|---|
| logistic_regression | 61.30% | 38.72% | 56.33% | 34.82% | 67.86% | 7.29 | 3.412 |
| random_forest | 71.76% | 55.46% | 60.15% | 50.72% | 76.13% | 6.76 | 9.102 |
| xgboost | 71.88% | 55.14% | 62.88% | 52.62% | 76.38% | 30.85 | 22.195 |

## Independent test set, attack vs benign (threshold tuned on validation)

| Model | Threshold | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|---|---|
| logistic_regression | 0.7427 | 75.14% | 98.69% | 85.32% | 40.00% | 1.31% | 0.957613 | 0.965084 |
| random_forest | 0.6080 | 82.26% | 98.27% | 89.56% | 25.97% | 1.73% | 0.981792 | 0.986318 |
| xgboost | 0.5955 | 81.19% | 98.06% | 88.83% | 27.83% | 1.94% | 0.981703 | 0.986749 |
| isolation_forest (unsupervised) | 95.0000 | 84.64% | 58.56% | 69.23% | 13.02% | 41.44% | 0.815051 | 0.806146 |

## Per-class results on the test set (xgboost)

| Class | Precision | Recall | F1 | Support | Flagged by anomaly detector |
|---|---|---|---|---|---|
| Analysis | 5.60% | 35.30% | 9.67% | 677 | 84.79% |
| Backdoor | 5.82% | 54.03% | 10.52% | 583 | 88.68% |
| DoS | 53.05% | 14.26% | 22.47% | 4089 | 59.87% |
| Exploits | 77.69% | 65.02% | 70.79% | 11132 | 26.84% |
| Fuzzers | 28.15% | 63.00% | 38.92% | 6062 | 28.11% |
| Generic | 99.56% | 97.44% | 98.49% | 18871 | 95.48% |
| Normal | 97.53% | 68.54% | 80.50% | 37000 | 13.02% |
| Reconnaissance | 90.75% | 82.21% | 86.27% | 3496 | 8.24% |
| Shellcode | 34.17% | 89.95% | 49.53% | 378 | 0.53% |
| Worms | 59.09% | 59.09% | 59.09% | 44 | 18.18% |

## Diagnostic subset: test rows with no feature-identical row in train_fit

> DIAGNOSTIC SUBSET - test rows with no feature-identical row in train_fit. Not a replacement benchmark: the primary result is the full published test partition.

- Two rows are feature-identical when every column in schema.MODEL_FEATURES (the model's inputs) is equal. The row id, the labels and the excluded columns ['stcpb', 'dtcpb'] are not compared, so feature-identical rows can still differ in the original CSV.
- Primary evaluation: 82332 rows. Diagnostic subset: 75443 rows (6889 excluded because they match a train_fit row).
- Validation overlap, reported separately: 1653 test rows match a validation row (1653 of them match validation only and remain in the diagnostic subset).
- Classes absent from the subset: none. Classes with fewer than 30 rows: none.

| Class | Primary rows | Diagnostic rows | Excluded |
|---|---|---|---|
| Analysis | 677 | 578 | 99 |
| Backdoor | 583 | 579 | 4 |
| DoS | 4089 | 2468 | 1621 |
| Exploits | 11132 | 9668 | 1464 |
| Fuzzers | 6062 | 5852 | 210 |
| Generic | 18871 | 17512 | 1359 |
| Normal | 37000 | 35849 | 1151 |
| Reconnaissance | 3496 | 2524 | 972 |
| Shellcode | 378 | 369 | 9 |
| Worms | 44 | 44 | 0 |

| Model | Accuracy | Macro F1 (present classes) | Weighted F1 | Attack precision | Attack recall | FPR | FNR |
|---|---|---|---|---|---|---|---|
| logistic_regression | 64.07% | 37.28% | 70.31% | 73.13% | 98.50% | 39.98% | 1.50% |
| random_forest | 74.54% | 53.17% | 78.28% | 80.86% | 98.05% | 25.63% | 1.95% |
| xgboost | 74.66% | 55.27% | 78.50% | 79.68% | 97.81% | 27.55% | 2.19% |

## Diagnostic subset: distinct test feature rows

> DIAGNOSTIC SUBSET - one row per distinct feature combination in the test partition (the first occurrence, with its own label). Not a replacement benchmark: the primary result is the full published test partition.

- 53946 rows scored; 28386 repeated rows excluded.
- Where feature-identical test rows carry different labels, the kept row has the label of the first occurrence in the file.
- Classes absent from the subset: none. Classes with fewer than 30 rows: none.

| Class | Distinct rows | Repeats excluded |
|---|---|---|
| Analysis | 312 | 365 |
| Backdoor | 70 | 513 |
| DoS | 1315 | 2774 |
| Exploits | 7126 | 4006 |
| Fuzzers | 4394 | 1668 |
| Generic | 3640 | 15231 |
| Normal | 34200 | 2800 |
| Reconnaissance | 2469 | 1027 |
| Shellcode | 377 | 1 |
| Worms | 43 | 1 |

| Model | Accuracy | Macro F1 (present classes) | Weighted F1 | Attack precision | Attack recall | FPR | FNR |
|---|---|---|---|---|---|---|---|
| logistic_regression | 59.94% | 38.12% | 67.17% | 58.93% | 97.21% | 39.12% | 2.79% |
| random_forest | 73.70% | 55.13% | 77.42% | 68.91% | 96.80% | 25.22% | 3.20% |
| xgboost | 73.95% | 57.73% | 77.62% | 67.35% | 96.29% | 26.95% | 3.71% |

## Label-conflict ceilings (dataset property, not a model result)

- A deterministic model gives feature-identical rows the same prediction. Where such rows carry different labels, at most the most frequent label in each feature group can be predicted correctly. The ceiling is that best case, summed over all groups, as a share of rows. It is an upper bound on accuracy for any model, not an expected score.

| Rows | Count | Rows in conflicting groups | 10-class accuracy ceiling | Attack-vs-benign accuracy ceiling |
|---|---|---|---|---|
| Test partition (primary evaluation) | 82332 | 8809 | 93.60% | 99.99% |
| Test rows with a feature-identical row in train_fit | 6889 | 3502 | 73.12% | 99.97% |
| Test rows with no such row (diagnostic subset) | 75443 | 5307 | 95.47% | 99.99% |
| Validation split | 21534 | 1681 | 93.84% | 99.78% |

Share of each class's test rows that sit in a feature group carrying more than one attack category:

| Class | Test rows | In conflicting groups | Share |
|---|---|---|---|
| Analysis | 677 | 619 | 91.43% |
| Backdoor | 583 | 526 | 90.22% |
| DoS | 4089 | 2830 | 69.21% |
| Exploits | 11132 | 3190 | 28.66% |
| Fuzzers | 6062 | 1257 | 20.74% |
| Generic | 18871 | 31 | 0.16% |
| Normal | 37000 | 8 | 0.02% |
| Reconnaissance | 3496 | 346 | 9.90% |
| Shellcode | 378 | 1 | 0.26% |
| Worms | 44 | 1 | 2.27% |

## Hybrid decision on the test set

| Rule | Precision | Recall | F1 | FPR | FNR |
|---|---|---|---|---|---|
| classifier_only | 81.19% | 98.06% | 88.83% | 27.83% | 1.94% |
| classifier_or_anomaly | 76.36% | 98.33% | 85.96% | 37.30% | 1.67% |
