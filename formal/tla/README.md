# Formal TLA+ Specifications

Executable TLA+ models under `formal/tla/` verify the stateful protocol and
reconciliation invariants of `unifi-client-updater` using TLC.

## Specifications

| Spec | Covered Files | Key Invariants | Bounds |
| :--- | :--- | :--- | :--- |
| `UniFiSessionLifecycle.tla` / `.cfg` | `unifi.py` | `TypeOK`, `ClosedClearsCredentials`, `ClosedNeverInFlight`, `UnauthorizedClearsCredentials`, `InFlightRequiresValidAuth`, `NoBlindPostRetry`, `RetriesBounded` | `MaxRetries = 2`, `MaxCalls = 2` |
| `ClientReconciliation.tla` / `.cfg` | `update_clients.py`, `unifi.py` | `TypeOK`, `NoMutationOnInvalidCsv`, `DryRunNeverMutates`, `NoDuplicateCreateAcrossRuns`, `NoWriteOnMissingId`, `DoneApplyConverged`, `IdempotentRerunNoWrites` | `Macs = {"m1", "m2"}`, `MaxRuns = 2` |

## Sync Policy

Each `.tla` file declares `\* @covers: <path>` headers and inline
`\* <path>:<line>` action anchors. Specs omit `\* @sync-commit:` so
`formal/tla/check_spec_drift.py` tracks each spec's git last-modified commit
automatically across squash merges and checks PR diffs with `--pr-base`.

## Local Commands

Check source anchors and commit drift:

```bash
python3 formal/tla/check_spec_drift.py --repo . --strict --format text
```

Run TLC model checking with coverage and dead-action failure:

```bash
python3 formal/tla/run_tlc.py --workers 1 --coverage 1 --fail-on-dead-actions
```
