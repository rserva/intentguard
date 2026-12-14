---
kind: invariant
id: INV-002
title: Idempotent mutation writes across API contract and runtime traces
status: active
severity: error
owners: ["platform-finance", "api-guild"]
scope:
  - "demo/ledger-service/openapi.yaml"
  - "demo/ledger-service/*.go"
  - "demo/ledger-service/artifacts/journey_traces.json"
checks:
  - id: rego-idempotency
    engine: rego
    policy: policies/inv-002-idempotency.rego
    description: "OpenAPI /transfers and /refunds require Idempotency-Key header and runtime retry replays return original tx_id."
---

# INV-002 — Idempotent mutation writes across API contract and runtime traces

Money moves exactly once. A client that retries a transfer because the network
dropped, a queue that redelivers a job, or an operator who double-clicks "submit"
must never produce a second ledger entry. This invariant holds the property at
two layers at once: the published API contract must *promise* idempotency, and
the running service must *demonstrate* it.

## The contract half

Every mutating operation in `demo/ledger-service/openapi.yaml` — today
`post /transfers` and `post /refunds` — declares a **required** `Idempotency-Key`
header parameter. "Required" is not a suggestion: a request without the key is
rejected at the edge with `400`, before any balance is read or written. The key
is opaque to callers and durable in the service; it is scoped to the caller's
namespace and retained for the replay window.

The contract is the source of truth that other teams generate clients from. If
the header disappears from the spec, generated SDKs stop sending it, and the
runtime guarantee silently evaporates. That is why a missing or non-required
`Idempotency-Key` parameter is an `error`, not a warning.

## The runtime half

A replayed key returns the **original** transaction, not a new one. The service
stores the first response body and transaction id against the key; a second
request carrying the same key short-circuits the write path and returns the
stored result with `duplicate_of` set to the original `tx_id`. The caller sees a
byte-identical response and a `200`, and the ledger gains exactly one row.

The journey trace in `demo/ledger-service/artifacts/journey_traces.json` is the
evidence that this actually happens. It must contain:

- a `transfers` array in which **every** entry carries a non-empty
  `idempotency_key`;
- at least one entry with `retried: true`, proving the replay path was
  exercised rather than merely assumed;
- for each retried entry, `duplicate_of == tx_id`, proving the replay returned
  the original transaction instead of minting a duplicate;
- no key appearing more than once among entries where `retried` is not `true`,
  proving no key was executed twice without a replay marker.

A trace with no retried transfer is a failure, not a pass. Untested idempotency
is indistinguishable from absent idempotency.

## Conflict behaviour

Idempotency keys are bound to the request they were first seen with. If the same
key arrives with a *different* payload — different amount, different recipient,
different currency — the service must refuse rather than silently return the
earlier result. The expected response is `409 Conflict` with a message naming
the original `tx_id`, so the caller can tell whether they are retrying or
accidentally reusing a key. Returning the stale original for a conflicting body
would hide a real intent change behind a success status.

Keys are also scoped: the same key string used by two different callers must not
collide, and a key must not be replayable across a currency or account boundary.

## Escalation

This invariant is owned jointly by `platform-finance` and `api-guild`. A failure
here means either the contract no longer promises idempotency or the service no
longer honours it — both are release blockers.

Do **not** resolve an INV-002 failure by weakening the check, deleting the
replayed entry from the trace, or dropping the required header from the spec. If
the intended behaviour has genuinely changed — for example, a new endpoint that
is naturally idempotent by construction, or a shortened replay window — raise a
proposal:

```
intentguard propose --intent INV-002 --target policies/inv-002-idempotency.rego \
  --rationale "<why the contract or replay semantics changed>" \
  --proposed-file <file>
```

The proposal is reviewed by an owner, and only on approval is the lockfile
re-cut with `intentguard lock --approver <name> --reason <msg>`. Until then the
check stays red and `intentguard verify` exits non-zero.