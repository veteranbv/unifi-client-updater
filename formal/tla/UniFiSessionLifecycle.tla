---- MODULE UniFiSessionLifecycle ----
\* @covers: unifi.py
\* Faithful model of Controller session, auth/CSRF custody, and method-aware
\* retry lifecycle in unifi.py:210-415. The client body helpers in
\* unifi.py:418-475 are covered by ClientReconciliation.tla.
EXTENDS Naturals

CONSTANTS MaxRetries, MaxCalls

VARIABLES
    session_open,    \* underlying requests.Session open (unifi.py:228,269,396)
    closed,          \* Controller._closed (unifi.py:233,266)
    auth_state,      \* {"authenticated", "unauthorized", "closed"} (unifi.py:234,267,328)
    has_cookie,      \* TOKEN cookie present in session.cookies (unifi.py:261,405)
    has_csrf,        \* X-Csrf-Token header present, from the same session as the cookie (unifi.py:260,406)
    in_flight,       \* {"none", "get", "put", "post"} active request() method (unifi.py:302)
    attempt,         \* 0..MaxRetries retry index in request() loop (unifi.py:311)
    post_attempts,   \* 0..2 HTTP dispatches executed for current POST call (unifi.py:308)
    calls_completed, \* 0..MaxCalls logical calls attempted (bounded scope)
    refused_calls    \* 0..1 failed-closed calls observed after auth invalidation or close

vars == <<
    session_open, closed, auth_state, has_cookie, has_csrf,
    in_flight, attempt, post_attempts, calls_completed, refused_calls
>>

TypeOK ==
    /\ session_open \in BOOLEAN
    /\ closed \in BOOLEAN
    /\ auth_state \in {"authenticated", "unauthorized", "closed"}
    /\ has_cookie \in BOOLEAN
    /\ has_csrf \in BOOLEAN
    /\ in_flight \in {"none", "get", "put", "post"}
    /\ attempt \in 0..MaxRetries
    /\ post_attempts \in 0..2
    /\ calls_completed \in 0..MaxCalls
    /\ refused_calls \in 0..1

\* unifi.py:383-415: connect() validates env/URL/site/cookie/CSRF/TLS before creating Controller
\* unifi.py:398-404: TLS verification defaults on. Configuration errors precede Init.
Init ==
    /\ session_open = TRUE
    /\ closed = FALSE
    /\ auth_state = "authenticated"
    /\ has_cookie = TRUE
    /\ has_csrf = TRUE
    /\ in_flight = "none"
    /\ attempt = 0
    /\ post_attempts = 0
    /\ calls_completed = 0
    /\ refused_calls = 0

\* unifi.py:294-311,363-364: GET is idempotent (max_attempts = max_retries + 1)
StartGet ==
    /\ ~closed
    /\ auth_state = "authenticated"
    /\ in_flight = "none"
    /\ calls_completed < MaxCalls
    /\ in_flight' = "get"
    /\ attempt' = 0
    /\ post_attempts' = 0
    /\ UNCHANGED <<session_open, closed, auth_state, has_cookie, has_csrf, calls_completed, refused_calls>>

\* unifi.py:294-311,366-367: PUT is idempotent (max_attempts = max_retries + 1)
StartPut ==
    /\ ~closed
    /\ auth_state = "authenticated"
    /\ in_flight = "none"
    /\ calls_completed < MaxCalls
    /\ in_flight' = "put"
    /\ attempt' = 0
    /\ post_attempts' = 0
    /\ UNCHANGED <<session_open, closed, auth_state, has_cookie, has_csrf, calls_completed, refused_calls>>

\* unifi.py:294-311,369-370: POST is non-idempotent by default (max_attempts = 1)
StartPost ==
    /\ ~closed
    /\ auth_state = "authenticated"
    /\ in_flight = "none"
    /\ calls_completed < MaxCalls
    /\ in_flight' = "post"
    /\ attempt' = 0
    /\ post_attempts' = 0
    /\ UNCHANGED <<session_open, closed, auth_state, has_cookie, has_csrf, calls_completed, refused_calls>>

\* unifi.py:313-359: HTTP 2xx or non-retryable 4xx/5xx (excluding 401/403) returns response.
\* unifi.py:318,343-349: redirects are disabled. Redirects and 2xx refusals both raise without retry.
\* unifi.py:271-283: any answer but 401/403 can renew the session. The CSRF token then changes with
\* the cookie, so both stay present and the model does not need a step for it.
DispatchSuccessOrNonRetryable ==
    /\ in_flight \in {"get", "put", "post"}
    /\ post_attempts' = IF in_flight = "post" THEN post_attempts + 1 ELSE 0
    /\ in_flight' = "none"
    /\ attempt' = 0
    /\ calls_completed' = calls_completed + 1
    /\ UNCHANGED <<session_open, closed, auth_state, has_cookie, has_csrf, refused_calls>>

\* unifi.py:327-333: HTTP 401/403 never retries; invalidates auth_state and clears credentials
DispatchAuthRejected ==
    /\ in_flight \in {"get", "put", "post"}
    /\ auth_state' = "unauthorized"
    /\ has_cookie' = FALSE
    /\ has_csrf' = FALSE
    /\ post_attempts' = IF in_flight = "post" THEN post_attempts + 1 ELSE 0
    /\ in_flight' = "none"
    /\ attempt' = 0
    /\ calls_completed' = calls_completed + 1
    /\ UNCHANGED <<session_open, closed, refused_calls>>

\* unifi.py:321-325,336-341: transient transport error or HTTP 429/502/503/504 retries ONLY idempotent methods
DispatchTransientRetry ==
    /\ in_flight \in {"get", "put"}
    /\ attempt < MaxRetries
    /\ attempt' = attempt + 1
    /\ UNCHANGED <<session_open, closed, auth_state, has_cookie, has_csrf, in_flight, post_attempts, calls_completed, refused_calls>>

\* unifi.py:308,321-359: retries exhausted on GET/PUT or first transient failure on POST fails without retry
DispatchTransientTerminal ==
    /\ \/ (in_flight \in {"get", "put"} /\ attempt = MaxRetries)
       \/ (in_flight = "post" /\ attempt = 0)
    /\ post_attempts' = IF in_flight = "post" THEN post_attempts + 1 ELSE 0
    /\ in_flight' = "none"
    /\ attempt' = 0
    /\ calls_completed' = calls_completed + 1
    /\ UNCHANGED <<session_open, closed, auth_state, has_cookie, has_csrf, refused_calls>>

\* unifi.py:295-300: request() fails closed when closed or unauthorized (no HTTP call dispatched)
RefuseUnauthorizedOrClosed ==
    /\ in_flight = "none"
    /\ (closed \/ auth_state = "unauthorized")
    /\ refused_calls = 0
    /\ refused_calls' = 1
    /\ UNCHANGED <<session_open, closed, auth_state, has_cookie, has_csrf, in_flight, attempt, post_attempts, calls_completed>>

\* unifi.py:255-269: close() / __exit__() clears credentials and closes underlying session
CloseController ==
    /\ ~closed
    /\ in_flight = "none"
    /\ closed' = TRUE
    /\ auth_state' = "closed"
    /\ session_open' = FALSE
    /\ has_cookie' = FALSE
    /\ has_csrf' = FALSE
    /\ UNCHANGED <<in_flight, attempt, post_attempts, calls_completed, refused_calls>>

\* Terminal stutter once Controller is closed so TLC still catches genuine deadlocks.
Terminated ==
    /\ closed
    /\ in_flight = "none"
    /\ UNCHANGED vars

Next ==
    \/ StartGet
    \/ StartPut
    \/ StartPost
    \/ DispatchSuccessOrNonRetryable
    \/ DispatchAuthRejected
    \/ DispatchTransientRetry
    \/ DispatchTransientTerminal
    \/ RefuseUnauthorizedOrClosed
    \/ CloseController
    \/ Terminated

\* Safety Invariants
ClosedClearsCredentials ==
    closed => (~session_open /\ ~has_cookie /\ ~has_csrf /\ auth_state = "closed")

ClosedNeverInFlight ==
    closed => (in_flight = "none")

UnauthorizedClearsCredentials ==
    (auth_state = "unauthorized") => (~has_cookie /\ ~has_csrf)

InFlightRequiresValidAuth ==
    (in_flight /= "none") =>
        (~closed /\ session_open /\ auth_state = "authenticated" /\ has_cookie /\ has_csrf)

NoBlindPostRetry ==
    /\ (in_flight = "post") => (attempt = 0)
    /\ post_attempts <= 1

RetriesBounded ==
    attempt <= MaxRetries
====
