# Security limitations

This page lists what the system protects against, and what it does not guarantee. The
stage-by-stage limitations of B5 and B6-0 remain in `PROGRESS.md` and still apply.

The security controls are described in `docs/SECURITY.md`. This page lists what the
system does **not** guarantee; where the two documents meet, this one takes precedence.

## What is not guaranteed

1. **Power loss and operating-system crashes.** The tests cover process termination
   only (`os._exit` in child processes), not power loss or OS crashes.
   * Since B6-FS every class that writes an audit entry, a security decision or a run's
     outcome commits with `synchronous=FULL`. Only T2 (run marked running) and the
     pending-clear follow-up use NORMAL, and losing either is safe: the run is recovered
     at start-up, and the class is refused until reviewed.
   * FULL is a request to the operating system. It is not proof that data survives a
     power cut.
2. **VFS and disk durability.** The runtime VFS and the physical disk's write
   ordering are not verified on the development PC. The B6 probe established only that this
   SQLite build lacks `POWERSAFE_OVERWRITE`, so 16 padding frames are reserved for
   every FULL-sync commit.
3. **Reserves are an engineering bound, not a proof.**
   * They are derived from the SQLite 3.45.1 source plus assumption A1 (interior
     B-tree pages have at least two children), and they are measured after every
     commit. An overrun blocks the class and never raises the reserve.
   * `L` is an operational limit, not a disk quota: other programs can still fill the
     disk.
4. **A full disk** fails a write cleanly (rollback; `507 insufficient_storage`), or
   leaves a class pending if the follow-up fails. Operator commands need space for
   their audit row, so free space first.
   * This was checked on a real full volume only in the Linux workspace, not on
     Windows.
   * On Linux a full disk surfaced as `disk I/O error` as well as `SQLITE_FULL`; both
     are handled.
5. **Restoring a backup restores its `user_version`,** including old pending or
   blocked bits, or none at all. After any restore, run `storage status` and
   reconcile before starting the server (`docs/OPERATOR_GUIDE.md`).
   * Editing the database by hand (e.g. with a SQLite browser) can change
     `user_version` silently.
   * An invalid value blocks every class until `storage resolve-invalid`.
6. **Only SQLite 3.45.1 may write.** Any other library version makes every write
   refuse, and reads continue. A Python or SQLite upgrade therefore needs a new
   validation (the PSOW probe and the T3 gate) before writes resume.
7. **Alert quality.** Alerts summarise the provisional model's verdicts. Synthetic
   tests prove the grouping, ranking and limits, not detection accuracy.
   * Only `attack` verdicts at score ≥ 0.95 alert; suspicious flows never do.
   * Runs from before B6 have no alerts and are never backfilled.
8. **Grouping memory.** At most 100,000 distinct keys are tracked per run; further
   keys go to their band's overflow alert. The Linux measurement was about 74 MiB for
   100,000 keys. It has not been measured on Windows (`grouping_memory.py` is
   optional).
9. **Rate limits are in-process.** They reset on restart and are not shared between
   processes. The workflow limit is 60 requests per minute per user.
10. **The workflow event cap is permanent.** An alert stops accepting changes after
    200 events, and there is no archive mechanism in B6.
11. **Refresh-token rows keep accumulating.** B6 counts them in its reserves but
    deletes nothing. Archive-and-purge is planned for B8.
12. **Rollback after alerts exist** means restoring the pre-B6 backup. The downgrade
    refuses while any alert exists, and an actual restore needs your explicit
    approval.
13. **The dashboard needs a current browser** (Chrome, Edge or Firefox). Its automated
    tests ran in headless Chrome on Linux; on the development Windows PC its pages were
    checked read-only in a browser (docs/FINAL_WINDOWS_VERIFICATION.md).
14. **Account administration is CLI only.** It requires stopping the server, which is
    a deliberate trade-off: there is no web endpoint that can create or elevate
    accounts.
15. **The audit log has no export or retention tooling.** It grows without limit, and
    the storage limit applies (`docs/DATABASE.md`, Maintenance).
