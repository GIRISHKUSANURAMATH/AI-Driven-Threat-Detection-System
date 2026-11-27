# AI-Driven Threat Detection System

A local, CPU-only network-intrusion detection system with a SOC-style dashboard. It
scores network-flow CSV files with a machine-learning model trained on the public
UNSW-NB15 dataset, groups high-confidence attack verdicts into alerts, and gives
analysts a triage workflow with a full audit trail. It runs on one Windows laptop (16 GB
RAM, no GPU) and needs no cloud service.

> **Model status.** The active model is a provisional research model (XGBoost).
> * On the UNSW-NB15 test set it detects 98.06% of attacks but flags 27.83% of normal
>   flows; 10-class macro-F1 is 52.62%.
> * It is not production-validated and knows only the UNSW-NB15 attack categories.
> * Treat alerts as leads for an analyst (`docs/ML_EVALUATION.md`).

## What it does

1. **Upload** a CSV of flows (UNSW-NB15 format). Each row is validated, then scored by
   the model and an anomaly detector: attack, suspicious or benign, with a category and
   a score.
2. **Alerts.** Attack verdicts scoring at least 0.95 are grouped by category, protocol,
   service and state:
   * three severity bands;
   * at most 400 alerts per run;
   * overflow alerts beyond that.
3. **Triage.** Analysts acknowledge, assign, note and resolve alerts, with four
   dispositions. Concurrent edits are detected, and every action is audited.
4. **Admission.** Every database write is admitted against a storage reserve derived
   from SQLite's source. A crash or a full disk leaves the system refusing writes, never
   corrupting them.

## Components

| Part | Technology | Folder |
|---|---|---|
| ML pipeline and inference engine | Python 3.11, scikit-learn, XGBoost | `ml/` (`threat_ml`) |
| API and storage | FastAPI, SQLAlchemy, Alembic, SQLite 3.45.1 (WAL) | `backend/` (`threat_api`) |
| Dashboard | React 19, TypeScript, Vite, Tailwind CSS, Recharts | `frontend/` |
| Operations | Windows PowerShell 5.1 scripts | `scripts/` |

One process serves both the API (`/api/v1`) and the dashboard (`/`) on
http://127.0.0.1:8000/, on this computer only.

## Application screenshots

Captured from a local installation (Brave, 75% zoom) after two 200-row demo uploads.
Usernames are redacted: each occurrence is covered by an `admin (redacted)` label.
Apart from cropping and those labels, the images are unedited.

### Overview

![Overview: model warning banner, summary counts, alerts by severity and 14-day activity](docs/screenshots/dashboard.png)
*Overview: summary counts, alerts by severity and the last 14 days of activity.*

![Overview, lower part: alert status, alerts by category, recent runs and system readiness](docs/screenshots/dashboard-lower.png)
*Overview, lower part: alert status, alerts by category, recent runs and system readiness.*

### Alerts

![Alert list with filters, showing alerts 61 to 53 with severity, category, protocol, flows, score and status](docs/screenshots/alerts.png)
*Alert list: filters, severity band, category, protocol/service/state, flow count, score and status.*

![Alert 1 detail: alert fields, actions, member flows and the start of its history](docs/screenshots/alert-detail.png)
*Alert detail (Generic #1, resolved): alert fields, actions, member flows and history.*

![Alert 1 detail, lower part: remaining member flows and the rest of its history](docs/screenshots/alert-detail-lower.png)
*Alert detail, lower part: the remaining member flows and the rest of the 7-event history (resolve, reopen, resolve).*

### Detection runs

![Detection runs: CSV upload panel and run history](docs/screenshots/detection-runs.png)
*Detection runs: CSV upload and the history of completed runs.*

### Model and evaluation

![Model page: provisional-model warning, active model and headline test-set metrics](docs/screenshots/model-evaluation.png)
*Model page: the provisional-model warning, the active model and its UNSW-NB15 test-set metrics.*

![Model page, lower part: per-category metrics and confusion matrix](docs/screenshots/model-evaluation-lower.png)
*Model page, lower part: per-category metrics and the confusion matrix.*

### Administration

![System status: readiness and model checks](docs/screenshots/system-status.png)
*System status (admin only): readiness and the model checks.*

![System status, lower part: all model checks passing and operator commands](docs/screenshots/system-status-lower.png)
*System status, lower part: all 13 model checks passing, and the operator commands.*

![Audit log with filters and the newest entries](docs/screenshots/audit-log.png)
*Audit log (admin only): filters and the newest entries.*

![Audit log, older entries: alert actions, upload, run and sign-ins](docs/screenshots/audit-log-lower.png)
*Audit log, older entries: alert assignment and acknowledgement, an upload and its run, and sign-ins, including a failed one.*

## First-time setup (Windows)

You need:
* Windows 11 with Windows PowerShell 5.1 (Windows 10 is untested);
* Python 3.11.9 from python.org, with the `py` launcher. The server accepts database
  writes only with SQLite 3.45.1, the version inside Python 3.11.9 on the reference PC;
* Node.js 22.12 or newer;
* internet access for the Python and npm packages;
* about 2 GB of free disk (`docs/INSTALLATION.md`).

Run every command from the project folder. A clean installation has been tested only on
Linux, not on a second Windows PC.

**1. Install the packages and create the first account.**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_ml.ps1
powershell -ExecutionPolicy Bypass -File scripts\setup_backend.ps1
powershell -ExecutionPolicy Bypass -File scripts\setup_frontend.ps1
cd backend
..\.venv\Scripts\python.exe -m threat_api.cli init-secret
..\.venv\Scripts\python.exe -m threat_api.cli init-db
..\.venv\Scripts\python.exe -m threat_api.cli create-admin --username <name>
cd ..
```

* `setup_ml.ps1` and `setup_backend.ps1` also run the test suites, which takes a while
  (`docs/WINDOWS_VERIFICATION.md` estimates 20–40 minutes for the full Tests stage on the
  reference laptop).
* `init-secret` writes `backend\.env` with a random signing key. Never commit that file.

**2. Download the dataset.** The repository contains no dataset rows. From the
[official UNSW-NB15 page](https://research.unsw.edu.au/projects/unsw-nb15-dataset),
download `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv` (`CSV Files` >
`Training and Testing Sets`) and put both in `data\raw\`. Read the dataset's terms first
(below). Check the files. This trains nothing; it writes a report to
`reports\candidates\check-<time>\` and a log to `logs\train.log`:

```powershell
.venv\Scripts\python.exe -m threat_ml.train --check-only
```

**3. Train and activate the first model.** The repository contains no trained model, so
until this step the server reports the model as unavailable and cannot score uploads.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\train_models.ps1
# <version> is printed as "CANDIDATE saved: models/<version>", e.g. 20261201-101500-xgboost
.venv\Scripts\python.exe -m threat_ml.promote --version <version>
.venv\Scripts\python.exe -m threat_ml.promote --version <version> --confirm --reason "first model"
```

* Training takes several minutes on a laptop CPU. Close memory-heavy programs first.
* The first command after training is a dry run: it changes nothing.
* With no active model, promotion applies only the file and report checks
  (`docs/ML_EVALUATION.md`). It then replaces the reports in `reports\` with your
  model's reports.
* A retrained model may not match the published figures exactly (for example with other
  library versions). Your own figures are on the dashboard's model page.

**4. Start the dashboard.**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start.ps1 -Open
```

Stop the server with `scripts\stop.ps1`.

**5. Make a demo CSV** (optional). This writes 200 rows of the testing file, 20 per
category, which is the shape of the smoke sample the verification scripts expect:

```powershell
New-Item -ItemType Directory -Force data\test_uploads | Out-Null
.venv\Scripts\python.exe -c "import pandas as p; d=p.read_csv('data/raw/UNSW_NB15_testing-set.csv'); d.groupby('attack_cat').sample(n=20, random_state=42).to_csv('data/test_uploads/b5-smoke-sample.csv', index=False)"
```

Create an analyst account (`docs/INSTALLATION.md`, *Accounts*), sign in as the analyst
and upload the file. The sample is far too small, and its category mix is not that of real
traffic, so it says nothing about detection quality; it only shows the workflow. `data\test_uploads\` is excluded from the
repository because it holds dataset rows.

**Upgrading an existing database?** Follow `docs/WINDOWS_VERIFICATION.md` instead: it
backs up and migrates in approved stages.

## Roles

* **viewer:** reads everything.
* **analyst:** also uploads, exports and works alerts.
* **admin:** also sees system status, the audit log and the account list.

Accounts are managed with the CLI (`docs/DATABASE.md`).

## Documentation

| Document | Contents |
|---|---|
| `docs/INSTALLATION.md` | requirements, first installation, configuration, accounts |
| `docs/USER_GUIDE.md` | using the dashboard: runs, alerts, workflow, model page |
| `docs/DEPLOYMENT.md` | scripts, start and stop, logs, resources, network exposure |
| `docs/ARCHITECTURE.md` | components, data flow, write path |
| `docs/API.md` | every endpoint, roles and error codes |
| `docs/DATABASE.md` | tables, CLI commands, backup and restore |
| `docs/STORAGE_ACCOUNTING.md` | write classes, reserve formulas, durability policy, SQLite assumptions |
| `docs/ALERTS.md` | alert policy v1, grouping, workflow rules |
| `docs/MIGRATIONS.md` | migration guard, revision 0003, recovery |
| `docs/OPERATOR_GUIDE.md` | storage state: pending, blocked, invalid; recovery |
| `docs/SECURITY.md` | security controls |
| `docs/SECURITY_AND_LIMITATIONS.md` | what is not guaranteed |
| `docs/ML_EVALUATION.md` | data, procedure, results, limitations, the evaluation gate |
| `docs/TESTING.md` | test suites, counts, skips, evidence |
| `docs/WINDOWS_VERIFICATION.md` | staged Windows verification and migration |
| `docs/TROUBLESHOOTING.md` | common problems |
| `docs/FINAL_RELEASE_REPORT.md` | release 1.0.8: features, evidence, security and performance findings, readiness |
| `docs/FINAL_WINDOWS_VERIFICATION.md` | release 1.0.8 on Windows: what is verified, from which evidence; the remaining checks |
| `docs/REMAINING_LIMITATIONS.md` | what the current release does not do or prove |
| `PROGRESS.md`, `CHANGELOG.md` | what was built and verified, stage by stage |

## Data and licence notes

* **UNSW-NB15 terms.** Copyright 2015, University of New South Wales; the authors, Nour
  Moustafa and Jill Slay, assert their rights. Both official sources grant free use for
  academic research purposes in perpetuity. They word commercial use differently:
  * the [UNSWorks dataset record](https://unsworks.unsw.edu.au/entities/dataset/4dc0e35c-6196-4c9d-945a-c50b981e5955/full)
    (`dcterms.rights`): "Use for commercial purposes is strictly prohibited";
  * the [UNSW project page](https://research.unsw.edu.au/projects/unsw-nb15-dataset):
    commercial use "should be agreed by the authors".

  The record's `dc.rights` field also says "GPL", with no licence text or link; this
  project does not rely on it. Neither source grants redistribution. This project
  therefore treats the dataset as academic-research use only: it is not used
  commercially and not redistributed. For any other use, contact the authors (the project
  page names Dr Nour Moustafa). This is a reading of the published terms, not legal
  advice.
* This repository therefore contains no dataset rows: the raw files, trained models and
  files made from dataset rows (`data/raw/`, `models/`, `data/test_uploads/`) are
  excluded (`.gitignore`). The files in `reports/` hold only aggregate figures.
* The tests use generated data and need no download.

### Citation

The UNSW project page asks everyone who uses the dataset to cite these five papers:

1. N. Moustafa and J. Slay, "UNSW-NB15: a comprehensive data set for network intrusion
   detection systems (UNSW-NB15 network data set)," *2015 Military Communications and
   Information Systems Conference (MilCIS)*, IEEE, 2015, pp. 1–6,
   doi: [10.1109/MilCIS.2015.7348942](https://doi.org/10.1109/MilCIS.2015.7348942).
2. N. Moustafa and J. Slay, "The evaluation of Network Anomaly Detection Systems:
   Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data
   set," *Information Security Journal: A Global Perspective*, vol. 25, no. 1–3,
   pp. 18–31, 2016,
   doi: [10.1080/19393555.2015.1125974](https://doi.org/10.1080/19393555.2015.1125974).
3. N. Moustafa et al., "Novel geometric area analysis technique for anomaly detection
   using trapezoidal area estimation on large-scale networks," *IEEE Transactions on Big
   Data*, 2017.
4. N. Moustafa et al., "Big data analytics for intrusion detection system: statistical
   decision-making using finite Dirichlet mixture models," in *Data Analytics and
   Decision Support for Cybersecurity*, Springer, Cham, 2017, pp. 127–156.
5. M. Sarhan, S. Layeghy, N. Moustafa and M. Portmann, "NetFlow Datasets for Machine
   Learning-Based Network Intrusion Detection Systems," in *Big Data Technologies and
   Applications (BDTA 2020) and Wireless Internet (WiCON 2020)*, Springer Nature, 2020,
   p. 117.
