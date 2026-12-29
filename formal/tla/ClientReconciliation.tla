---- MODULE ClientReconciliation ----
\* @covers: update_clients.py
\* @covers: unifi.py
\* Faithful model of pre-flight CSV validation, rest/user diff planning,
\* dry-run preview, fail-fast apply, and second-run convergence/idempotency
\* in update_clients.py:52-319 and unifi.py:418-486.
EXTENDS Naturals

CONSTANTS Macs, MaxRuns

VARIABLES
    phase,               \* {"idle", "validated", "fetched", "planned", "applying", "failed", "done"}
    run,                 \* 1..MaxRuns reconciliation attempt number
    dry_run,             \* BOOLEAN (--dry-run preview mode, update_clients.py:224-239)
    csv_valid,           \* BOOLEAN (pre-flight MAC/IP/header/width/duplicate check, update_clients.py:52-111)
    desired,             \* [Macs -> {"v1", "v2"}] desired normalized client payload per MAC
    controller,          \* [Macs -> {"absent", "v1", "v2"}] remote rest/user state
    missing_id,          \* SUBSET Macs (remote record missing or unsafe _id, update_clients.py:127-131,161)
    plan,                \* [Macs -> {"none", "noop", "update", "create"}]
    remaining,           \* SUBSET Macs actions not yet processed in apply loop
    created_in_run,      \* SUBSET Macs created via POST in current run (update_clients.py:222,250-253)
    create_count,        \* [Macs -> 0..2] cumulative POST rest/user calls per MAC across runs
    write_count,         \* 0..6 cumulative PUT+POST calls across runs
    writes_in_run,       \* 0..2 PUT+POST calls in current run
    converged_before_run \* BOOLEAN: TRUE when controller already matched desired at start of run

vars == <<
    phase, run, dry_run, csv_valid, desired, controller, missing_id,
    plan, remaining, created_in_run, create_count, write_count,
    writes_in_run, converged_before_run
>>

TypeOK ==
    /\ phase \in {"idle", "validated", "fetched", "planned", "applying", "failed", "done"}
    /\ run \in 1..MaxRuns
    /\ dry_run \in BOOLEAN
    /\ csv_valid \in BOOLEAN
    /\ desired \in [Macs -> {"v1", "v2"}]
    /\ controller \in [Macs -> {"absent", "v1", "v2"}]
    /\ missing_id \subseteq Macs
    /\ plan \in [Macs -> {"none", "noop", "update", "create"}]
    /\ remaining \subseteq Macs
    /\ created_in_run \subseteq Macs
    /\ create_count \in [Macs -> 0..2]
    /\ write_count \in 0..6
    /\ writes_in_run \in 0..2
    /\ converged_before_run \in BOOLEAN

\* Initial state before update_clients.main() validates CSV and connects.
Init ==
    /\ phase = "idle"
    /\ run = 1
    /\ dry_run \in BOOLEAN
    /\ csv_valid \in BOOLEAN
    /\ desired = [m \in Macs |-> "v1"]
    /\ controller \in [Macs -> {"absent", "v1", "v2"}]
    /\ missing_id \in {{}, {"m1"}}
    /\ \A m \in missing_id : controller[m] /= "absent"
    /\ plan = [m \in Macs |-> "none"]
    /\ remaining = {}
    /\ created_in_run = {}
    /\ create_count = [m \in Macs |-> 0]
    /\ write_count = 0
    /\ writes_in_run = 0
    /\ converged_before_run = (\A m \in Macs : controller[m] = desired[m])

\* update_clients.py:52-124,302: load_client_csv validates every row up front
ValidateCsvPass ==
    /\ phase = "idle"
    /\ csv_valid = TRUE
    /\ phase' = "validated"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:52-124,302: invalid row width (unifi.py:478-485), MAC, IP, missing or misspelled header, or duplicate MAC aborts pre-flight
ValidateCsvFail ==
    /\ phase = "idle"
    /\ csv_valid = FALSE
    /\ phase' = "failed"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:304-307: GET rest/user succeeds
FetchExistingOk ==
    /\ phase = "validated"
    /\ phase' = "fetched"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:305-306: GET rest/user fails, is refused or is redirected before any write
FetchExistingFail ==
    /\ phase = "validated"
    /\ phase' = "failed"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:134-198, unifi.py:462-475: pure diff plan when every existing client has a safe _id
BuildPlanOk ==
    /\ phase = "fetched"
    /\ \A m \in Macs : controller[m] /= "absent" => m \notin missing_id
    /\ plan' = [m \in Macs |->
        IF controller[m] = "absent" THEN "create"
        ELSE IF controller[m] = desired[m] THEN "noop"
        ELSE "update"]
    /\ phase' = "planned"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:127-131,161: existing client missing or unsafe _id fails closed before any write
BuildPlanMissingIdFail ==
    /\ phase = "fetched"
    /\ \E m \in Macs : controller[m] /= "absent" /\ m \in missing_id
    /\ phase' = "failed"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:224-239: --dry-run previews actions and issues zero PUT/POST writes
FinishDryRun ==
    /\ phase = "planned"
    /\ dry_run = TRUE
    /\ phase' = "done"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:241: enter apply loop when dry_run = FALSE
StartApply ==
    /\ phase = "planned"
    /\ dry_run = FALSE
    /\ phase' = "applying"
    /\ remaining' = Macs
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:242-244: noop action skips HTTP write
ApplyNoop(m) ==
    /\ phase = "applying"
    /\ m \in remaining
    /\ plan[m] = "noop"
    /\ remaining' = remaining \ {m}
    /\ UNCHANGED <<phase, run, dry_run, csv_valid, desired, controller, missing_id, plan, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:245-248: PUT rest/user/{_id} updates drifted client
ApplyUpdateOk(m) ==
    /\ phase = "applying"
    /\ m \in remaining
    /\ plan[m] = "update"
    /\ write_count < 6
    /\ writes_in_run < 2
    /\ controller' = [controller EXCEPT ![m] = desired[m]]
    /\ remaining' = remaining \ {m}
    /\ write_count' = write_count + 1
    /\ writes_in_run' = writes_in_run + 1
    /\ UNCHANGED <<phase, run, dry_run, csv_valid, desired, missing_id, plan, created_in_run, create_count, converged_before_run>>

\* update_clients.py:249-254: POST rest/user creates absent client once
ApplyCreateOk(m) ==
    /\ phase = "applying"
    /\ m \in remaining
    /\ plan[m] = "create"
    /\ m \notin created_in_run
    /\ create_count[m] < 2
    /\ write_count < 6
    /\ writes_in_run < 2
    /\ controller' = [controller EXCEPT ![m] = desired[m]]
    /\ remaining' = remaining \ {m}
    /\ created_in_run' = created_in_run \cup {m}
    /\ create_count' = [create_count EXCEPT ![m] = @ + 1]
    /\ write_count' = write_count + 1
    /\ writes_in_run' = writes_in_run + 1
    /\ UNCHANGED <<phase, run, dry_run, csv_valid, desired, missing_id, plan, converged_before_run>>

\* update_clients.py:201-214,247,252: HTTP failure, auth failure, refusal or redirect during PUT/POST aborts loop fail-fast
ApplyWriteFailFast(m) ==
    /\ phase = "applying"
    /\ m \in remaining
    /\ plan[m] \in {"update", "create"}
    /\ phase' = "failed"
    /\ remaining' = {}
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* update_clients.py:258-263: all planned actions processed
FinishApply ==
    /\ phase = "applying"
    /\ remaining = {}
    /\ phase' = "done"
    /\ UNCHANGED <<run, dry_run, csv_valid, desired, controller, missing_id, plan, remaining, created_in_run, create_count, write_count, writes_in_run, converged_before_run>>

\* Re-running update_clients.py on the same valid CSV converges remaining drift
\* and performs zero writes once controller already matches desired.
StartRetryRun ==
    /\ phase \in {"failed", "done"}
    /\ run < MaxRuns
    /\ csv_valid = TRUE
    /\ run' = run + 1
    /\ phase' = "idle"
    /\ dry_run' = FALSE
    /\ plan' = [m \in Macs |-> "none"]
    /\ remaining' = {}
    /\ created_in_run' = {}
    /\ writes_in_run' = 0
    /\ converged_before_run' = (\A m \in Macs : controller[m] = desired[m])
    /\ UNCHANGED <<csv_valid, desired, controller, missing_id, create_count, write_count>>

Terminated ==
    /\ phase \in {"done", "failed"}
    /\ (run = MaxRuns \/ csv_valid = FALSE)
    /\ UNCHANGED vars

Next ==
    \/ ValidateCsvPass
    \/ ValidateCsvFail
    \/ FetchExistingOk
    \/ FetchExistingFail
    \/ BuildPlanOk
    \/ BuildPlanMissingIdFail
    \/ FinishDryRun
    \/ StartApply
    \/ (\E m \in Macs :
            \/ ApplyNoop(m)
            \/ ApplyUpdateOk(m)
            \/ ApplyCreateOk(m)
            \/ ApplyWriteFailFast(m))
    \/ FinishApply
    \/ StartRetryRun
    \/ Terminated

\* Safety Invariants
NoMutationOnInvalidCsv ==
    ~csv_valid => (write_count = 0)

DryRunNeverMutates ==
    dry_run => (writes_in_run = 0)

NoDuplicateCreateAcrossRuns ==
    \A m \in Macs : create_count[m] <= 1

NoWriteOnMissingId ==
    (\E m \in Macs : controller[m] /= "absent" /\ m \in missing_id) => (write_count = 0)

DoneApplyConverged ==
    (phase = "done" /\ ~dry_run) => (\A m \in Macs : controller[m] = desired[m])

IdempotentRerunNoWrites ==
    converged_before_run => (writes_in_run = 0)
====
