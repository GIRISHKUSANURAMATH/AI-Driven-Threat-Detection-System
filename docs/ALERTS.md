# Alerts: policy, workflow and API (stage B6)

Alerts are **model output to be triaged, not confirmed incidents**. The active model is
provisional; nothing in B6 measures or claims detection accuracy, and the tests use
synthetic data and synthetic scores.

## Policy version 1 (B6b)

Stored once in `alert_policies` (append-only) as canonical JSON with its SHA-256
(`3772782e…e55e138`). At start-up and inside every T3 the stored row must equal the
code's policy exactly; otherwise uploads are refused (`503 alert_policy_mismatch`),
readiness reports `alert_policy: mismatch`, and every read keeps working.

| Rule | Value |
|---|---|
| Eligible flows | `verdict = 'attack'` **and** `attack_score ≥ 0.95` (suspicious and benign never alert) |
| Bands | low [0.95, 0.99), medium [0.99, 0.999), high [0.999, 1] |
| Group key | band, predicted category, proto, service, state (values as stored in the results file) |
| Key length | each value ≤ 32 characters (CHECK in SQLite); a longer value goes to the band's overflow alert |
| Ranking | highest max score, most members, higher band, then the key fields ascending (deterministic) |
| Alerts per run | at most 400 |
| Overflow | flows not in a kept group: one overflow alert per band (at most 3); kept groups `k = 400 − j` for the smallest `j` in 0..3 that leaves at most `j` bands needing one, so 397–400 alerts when overflow occurs |
| `high_volume` | a kept high-band group with ≥ 50 members (never an overflow alert) |
| Memory | at most 100,000 distinct keys tracked while scoring; flows of keys first seen later are counted in their band's overflow alert. Linux tracemalloc peak for 100,000 keys: below the 128 MiB budget (measured by the tests; Windows figure measured by the verification guide) |

Every eligible flow belongs to exactly one alert (tested by paging through every
alert's members). Duplicates are impossible: the full key is UNIQUE per run (normal
alerts) and a run has at most one overflow alert per band (partial UNIQUE index).

Generation happens while the run is scored (one pass, nothing re-read) and the alerts
are stored in **T3**, the same transaction that marks the run completed. Runs completed
before B6 show `alerts_generated: false` and are never backfilled.

## Members

`GET /alerts/{id}/members?limit=1..100[&after_score=…&after_row=…]` reads the run's
verified results file with `INDEXED BY ix_score`, ordered by score then row number
(descending), with keyset pagination (`(attack_score, row_number) < (?, ?)`; no OFFSET
scans). Overflow members exclude the band's kept keys with `NOT EXISTS (… json_each …)`.
Every member query is checked before it runs: a plan with a temporary B-tree, or
bytecode with `OpenEphemeral`, `SorterOpen` or `OpenAutoindex`, is refused.

## Workflow (B6c)

| Action | From | Result |
|---|---|---|
| `acknowledge` | new | investigating |
| `assign` (`assignee_id`) | new, investigating | assignee set |
| `unassign` | new, investigating | assignee cleared |
| `resolve` (`disposition`) | new, investigating | resolved |
| `reopen` | resolved | investigating, disposition cleared |
| `note` (`note`, 1–2,000 characters) | any | note event only |

Dispositions: `true_positive`, `false_positive`, `benign`, `inconclusive`.

* **Optimistic concurrency:** every request carries the `row_version` it saw; a
  different stored version → `409 alert_version_conflict`, nothing written. Two
  simultaneous changes: one succeeds, the other gets 409 (tested).
* **No-op suppression:** acknowledging an investigating alert, assigning the current
  assignee, resolving with the current disposition, reopening an investigating alert,
  unassigning an unassigned alert → `200 {"changed": false}`, nothing written.
* Impossible transitions → `409 invalid_transition`; malformed requests → `422`.
* At most **200 events** per alert (`409 alert_event_limit`).
* **60 actions per minute per user** (`429`; setting
  `THREAT_API_ALERT_ACTION_RATE_LIMIT`). Refused requests (409, 422, 429) are logged,
  never recorded in the database.
* Analysts and admins act; viewers read. Only **active analysts and admins** can be
  assigned.
* Each change is one admitted transaction of class `workflow` (at most 8 new pages):
  the alert row (`row_version + 1`, `event_count + 1`), one `alert_events` row, one audit
  entry `alert.<action>` (the note's length is audited, not its text).
* SQLite triggers refuse deleting alerts, changing their grouping fields, an update
  that does not raise `row_version` by exactly one, and any change to events or
  policies.

No bulk actions and no alert CSV export in B6.

## API

| Method and path | Role | Notes |
|---|---|---|
| `GET /api/v1/detections/runs/{run_id}/alerts` | viewer | the run's alerts by rank; `alerts_generated`, counts |
| `GET /api/v1/alerts/{alert_id}` | viewer | one alert |
| `GET /api/v1/alerts/{alert_id}/members` | viewer | keyset pages of member flows (completed runs only) |
| `GET /api/v1/alerts/{alert_id}/events` | viewer | the history, by sequence |
| `POST /api/v1/alerts/{alert_id}/actions` | analyst | body `{"action", "row_version", "assignee_id"?, "disposition"?, "note"?}`; returns `{"changed", "alert"}` |

Run responses (`GET /api/v1/detections/runs[/{id}]`) gain `alerts_generated`,
`alert_count`, `alert_overflow_count`, `alert_eligible_flows`. Readiness gains
`storage`, `storage_blocked`, `storage_pending`, `alert_policy`.

New error codes: `storage_write_refused` (503), `insufficient_storage_reserve` (507),
`storage_limit_reached` (507), `insufficient_storage` (507), `database_busy` (503),
`alert_policy_mismatch` (503), `alert_not_found` (404), `alert_version_conflict` (409),
`invalid_transition` (409), `alert_event_limit` (409), `invalid_workflow_request` (422).
Members of an alert whose run is not completed: `409 run_not_completed` (B5's code).
