# User guide

Open http://127.0.0.1:8000/ after `scripts\start.ps1`. Sign in with the account an
administrator created for you. A first sign-in asks for a new password: at least 12
characters, not common, not based on your username.

## Roles

| Role | Can |
|---|---|
| viewer | read the overview, runs, results, alerts, events, model page, own account |
| analyst | everything a viewer can, plus upload CSV files, export results, and work alerts |
| admin | everything an analyst can, plus system status, the audit log and the account list |

Accounts are created and changed by an administrator with the CLI (`docs/DATABASE.md`).

## Overview

Every figure is computed from the database when the page loads; nothing is estimated.
The page shows:
* open and high-severity alerts;
* flows scored and the verdict counts (attack, suspicious, benign);
* alerts by severity band, status and predicted category;
* activity over the last 14 days;
* recent runs;
* for admins, system readiness.

## Detection runs

* **Upload (analyst).** Choose a CSV in the UNSW-NB15 flow format and select *Upload
  and score*.
  * The file is validated: refused rows are counted by column, and a file with too many
    bad rows is refused.
  * It is then scored in the background. The run page refreshes until it completes.
  * Uploading the same file twice is refused unless you tick *Upload again*.
* **Run page.**
  * Run facts and the verdict counts.
  * The alerts the run produced.
  * Every scored flow, paged, filterable by verdict and sortable by score.
  * *Export CSV* (analyst) downloads the scored results. The export is audited.
* Runs completed before alerting existed (stage B6) say *no alerts*. They are never
  backfilled. The Overview says how many such runs there are and how many attack
  verdicts they hold. To get alerts for that data, upload the file again with *Upload
  again if this file was already scored* ticked. The new run is scored with the current
  model and generates alerts under the current policy. The old run stays as it is.

## Alerts

* **What becomes an alert.** An alert groups flows with an `attack` verdict and a score
  of at least 0.95, sharing category, protocol, service and state.
  * Bands: low ≥ 0.95, medium ≥ 0.99, high ≥ 0.999.
  * A run has at most 400 alerts. Beyond that, each band has one *overflow* alert.
  * *High volume* means 50 or more flows in the high band.
  * Suspicious (anomaly-only) verdicts never create alerts.
  * Severity is the score band only. The category does not change it: a Fuzzers
    alert whose flows score 0.974 to 0.977 is low, because no flow reaches 0.99.
* **The alert list** filters by status, band, assignee and run. It shows newest first,
  with *Load more*.
* **The alert page** shows the member flows (highest score first) and the history.
  Analysts can:
  * *Acknowledge* (new → investigating);
  * *Assign* to an active analyst or admin, or *Unassign*;
  * *Resolve* as true positive, false positive, benign or inconclusive;
  * *Reopen* (back to investigating);
  * add a *note* of up to 2,000 characters.
* **Version checks.** Each action carries the alert's version. If someone changed the
  alert first, nothing is saved and the page reloads. A request that would change
  nothing saves nothing.
* **Limits.** An alert accepts at most 200 events, and each user can perform 60 actions
  per minute.

## Model & evaluation

This page shows the active model and its offline test metrics: binary recall,
false-positive rate, F1, ROC-AUC, 10-class macro-F1 and accuracy, per-category metrics,
and the confusion matrix. The model is a provisional research model
(docs/ML_EVALUATION.md): treat every alert as a lead for an analyst, not a confirmed
incident.

## Administration (admins)

* **System status** shows readiness: database, model and its checks, storage state
  (blocked or pending write classes), and the alert policy.
* **Audit log** lists every security-relevant action, newest first. You can filter by
  action (end with `.` for a prefix, e.g. `auth.`), outcome and username. It is read
  only.
* **Accounts** is the read-only list of accounts, with the CLI commands that change them.

## When something is wrong

* A red bar at the top means the server is not answering or the computer is offline.
* Error messages show a code and a request ID. Give both to an administrator.
* "Writes of this kind are stopped" means the storage state blocks that kind of write;
  an administrator must check it (docs/OPERATOR_GUIDE.md).
* "Not enough storage" means the database, or the disk, is near its limit.
* "Too many session checks in a short time" appears after many page reloads within a
  minute. If you were signed in, your session has not ended: wait the time shown, then
  reload.
* `docs/TROUBLESHOOTING.md` covers the common cases.
