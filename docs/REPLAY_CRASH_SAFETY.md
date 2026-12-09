# Replay ledger crash-safety limitation

The persistent replay ledger (`data/replay.jsonl`) records `(device_id, report_id)`
**after** a report is accepted and written to latest-report storage.

If the process crashes after accepting a report but before the replay record is
durably flushed, a replay of that same `report_id` **may be accepted once** after
restart within the retention window.

This trade-off is intentional: a small persistent ledger is preferred over
pure in-memory replay protection that is lost entirely on every restart.
