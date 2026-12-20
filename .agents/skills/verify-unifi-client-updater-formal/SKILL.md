---
name: verify-unifi-client-updater-formal
description: >-
  Verify unifi-client-updater formal TLA+ models and source-code sync whenever
  changing unifi.py, update_clients.py, or specs under formal/tla/. Runs strict
  drift checks and TLC model checking with coverage and zero dead actions.
---

# Verify unifi-client-updater Formal Models

Use this skill before finishing any change that touches `unifi.py`,
`update_clients.py`, or any specification under `formal/tla/`.

## Why TLA+ and TLC

The two models guard stateful session, credential-custody, retry, pre-flight
validation, dry-run, fail-fast, and rerun-idempotency invariants where unit
tests rarely explore every interleaving. Bounded model checking with TLC
explores every reachable state inside explicit finite bounds in under one
second, both locally via `formal/tla/run_tlc.py` and in `.github/workflows/ci.yml`
against SHA-256-pinned `tla2tools.jar` `v1.7.4`
(`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`).

## Sync Policy

Specs declare explicit `\* @covers: <path>` headers and inline
`\* <path>:<line>` action anchors, and omit `\* @sync-commit:` so
`formal/tla/check_spec_drift.py` tracks each spec's git last-modified commit on
squash-merged `main` and validates PR diffs via `--pr-base` on pull requests.

## Coverage Map

### Session, Auth Custody, and Method-Aware Retries

Guarded promise: closing a `Controller` or receiving HTTP `401`/`403` clears
in-memory `TOKEN` and `X-Csrf-Token` credentials immediately and blocks all
subsequent dispatches, while transient retries apply only to idempotent methods
(`GET`, `PUT`) and never blindly retry `POST`.
Harm if broken: credential retention after exit, auth-failure retry storms, or
duplicate client creation on ambiguous `POST` failures.

| Spec | Covered Files | Invariants | Explicit Bounds |
| :--- | :--- | :--- | :--- |
| `UniFiSessionLifecycle.tla` / `.cfg` | `unifi.py` | `TypeOK`, `ClosedClearsCredentials`, `ClosedNeverInFlight`, `UnauthorizedClearsCredentials`, `InFlightRequiresValidAuth`, `NoBlindPostRetry`, `RetriesBounded` | `MaxRetries = 2`, `MaxCalls = 2` |

### Client CSV Reconciliation, Dry-Run, and Rerun Idempotency

Guarded promise: malformed CSV inputs, duplicate MACs, missing remote `_id`
fields, and `--dry-run` invocations never mutate the controller, failed apply
runs stop fail-fast without duplicate `POST rest/user` creates across reruns,
and a rerun after convergence issues zero writes.
Harm if broken: partial controller mutations from invalid CSVs, `api.err.MacUsed`
failures on duplicate creates, or unintended writes during dry-run or reruns.

| Spec | Covered Files | Invariants | Explicit Bounds |
| :--- | :--- | :--- | :--- |
| `ClientReconciliation.tla` / `.cfg` | `update_clients.py`, `unifi.py` | `TypeOK`, `NoMutationOnInvalidCsv`, `DryRunNeverMutates`, `NoDuplicateCreateAcrossRuns`, `NoWriteOnMissingId`, `DoneApplyConverged`, `IdempotentRerunNoWrites` | `Macs = {"m1", "m2"}`, `MaxRuns = 2` |

## Assumptions and Exclusions

- External concurrent writers modifying the UniFi controller between
  `GET rest/user` and `PUT`/`POST` are outside the model.
- Process `SIGKILL` mid-HTTP-socket write and TCP half-open ambiguity on a
  single `POST` (where the server creates the record before dropping the reply)
  are outside the finite retry bound; `NoBlindPostRetry` ensures the client
  never amplifies that ambiguity with an automatic second `POST`.
- Pure parser, validator, CSV atomicity, and secret-redaction invariants are
  verified directly against real Python code in `tests/test_properties.py`
  using Hypothesis rather than hand-modeled in TLA+.

## Verification Workflow

Run all commands from the repository or worktree root.

### 1. Check Covered Files and Source Anchors

Full-history strict drift check (matches `main` CI):

```bash
python3 formal/tla/check_spec_drift.py --repo . --strict --format text
```

PR-scoped strict drift check on a feature branch (matches pull-request CI):

```bash
python3 formal/tla/check_spec_drift.py --repo . --strict --pr-base origin/main --format text
```

### 2. Run TLC Model Checking With Coverage and Dead-Action Failure

Local check (auto-discovers `tla2tools.jar` via `$TLA2TOOLS_JAR` or standard
install paths):

```bash
python3 formal/tla/run_tlc.py --workers 1 --coverage 1 --fail-on-dead-actions
```

CI-equivalent pinned `v1.7.4` check (when `tla2tools.jar` `v1.7.4` is at
`/tmp/tla2tools.jar`):

```bash
python3 formal/tla/run_tlc.py --jar /tmp/tla2tools.jar --expected-sha256 936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88 --workers 1 --coverage 1 --fail-on-dead-actions
```

### 3. Read the Verdict: Real Code Bug vs. Modeling Error

- `check_spec_drift.py`:
  - Exit `0`: all specs are `in_sync` with valid `@covers` and `path:line`
    anchors.
  - Exit `2`: at least one spec is `stale`, has `broken_anchors`,
    `ambiguous_anchors`, or is `unanchored`. Re-run with `--format json` to
    inspect exact lines and commits.
  - Exit `1`: invalid arguments or git error (ensure full git history is
    available).
- `run_tlc.py`:
  - Exit `0`: every spec completed with TLC's success banner, zero invariant
    violations, zero deadlocks, and zero dead actions (`dead=0`).
  - Exit `1`: invariant violation, deadlock, dead action, timeout, or missing
    completion banner/coverage output.
  - Exit `2`: CLI error, missing `tla2tools.jar`/`java`, orphan `.cfg`/`.tla`,
    or JAR SHA-256 mismatch.
- Separating a real code bug from modeling drift:
  1. Map every action in the TLC counterexample back to its `\* <path>:<line>`
     anchor in the `.tla` file.
  2. Read the Python code at those lines and confirm whether the code allows
     that transition order.
  3. If the code allows the counterexample, fix the code and add a regression
     test. Never weaken an invariant to force a green run.
  4. If the code already prevents the transition after a refactor, update the
     `.tla` action and line anchors to match the code and re-run both checks.

### 4. Inspect Reachable Graphs Visually

To render either spec's reachable state graph as a Mermaid state diagram or
inspect shortest counterexamples in plain English, invoke the `statechart`
skill by name.

### 5. Keep Specs Synced After Future Changes

Update the corresponding `.tla` spec only after confirming every action, guard,
atomicity boundary, and `path:line` anchor matches the changed Python code and
both `check_spec_drift.py --repo . --strict` and
`run_tlc.py --workers 1 --coverage 1 --fail-on-dead-actions` exit `0`.

For periodic post-merge reconciliation, use the
`maintain-formal-verification-skill` skill.
