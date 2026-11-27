# Remaining limitations (Release 1.0.8)

What this release does not do, or does not prove. `docs/SECURITY_AND_LIMITATIONS.md`
has the full technical list; this is the summary for anyone judging the project.

## Detection quality

* **Lab model.** The model is XGBoost trained and tested on UNSW-NB15 (lab traffic from
  2015). On its test partition:
  * binary recall 98.06%;
  * **false-positive rate 27.83%**: about 1 normal flow in 4 is called an attack;
  * binary F1 88.83%; ROC-AUC 0.9817;
  * **10-class macro-F1 52.62%**; accuracy 71.88%.
* **No real-traffic evidence.** None of these figures describe any other network.
* **Weak categories.** Analysis and Backdoor have low precision, so they are marked
  "low" reliability and never raise alert severity.
* **No other attack types.** The model knows only the UNSW-NB15 categories.
* **Provisional.** It is not production-validated. Alerts are leads for an analyst,
  not confirmed incidents.
* **No explanations.** Verdicts come without per-feature reasons.
* **Below-threshold verdicts.** Only attack verdicts scoring ≥ 0.95 become alerts (alert
  policy v1). The rest are listed in the run, with no alert.

## Scope

* **Input.** CSV upload of UNSW-NB15-format flows only. No live capture, no SIEM or
  syslog input, no notifications.
* **Deployment.** One computer, one server process, SQLite. It listens on 127.0.0.1
  only: there is no TLS and no access from other machines.
* **Accounts.**
  * They are managed with the CLI while the server is stopped; there is no account
    rename.
  * Passwords and Argon2 hashing only: no multi-factor sign-in or single sign-on.
* **Records.** Runs, alerts and audit entries cannot be deleted or archived, by design.
  Storage admission refuses uploads before the disk budget runs out.

## Evidence not available

* **Power loss.** FULL sync is configured for security writes, but survival of a power
  cut depends on Windows, the disk and its controller, and was not tested.
* **A real full disk** was not tested; admission control was tested with simulated
  limits.
* **Second Windows machine.** No clean installation was done on one. A clean
  installation on Linux (workspace) passed.
* **Performance at scale.**
  * Throughput was measured in the workspace, not on Windows: about 5,300 rows/s for
    20,000 rows on 2 CPUs, with peak server memory under 400 MiB.
  * The upload limit is 100,000 rows and 25 MB per file.
* **External security review.** None was done: no penetration test or third-party
  audit.

## Resolved since Release 1.0

* **Alert workflow on Windows.** `scripts\verify_alert_workflow.ps1 -Confirm` passed on
  2026-11-26, all 29 checks (docs/FINAL_WINDOWS_VERIFICATION.md, section 3).
* **Favicon.** `frontend\public\favicon.svg` is the original one-line SVG again and
  matches the manifest (Preflight, 233 of 233 files).

## Data publication

* **No dataset rows are published.** The UNSW-NB15 terms grant academic research use
  and grant no redistribution; the two official sources word the commercial-use
  restriction differently (README, *Data and licence notes*). The raw files, trained models and
  files made from dataset rows stay out of the repository (README, *Data and licence
  notes*). Anyone running the project downloads the dataset and trains a model
  themselves.
