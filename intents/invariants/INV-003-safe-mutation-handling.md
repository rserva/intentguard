---
kind: invariant
id: INV-003
title: Explicit error propagation and non-bypassable mutation guards
status: active
severity: error
owners: ["security", "platform-finance"]
scope:
  - demo/ledger-service/ledger.go
checks:
  - id: agent-mutation-safety
    engine: agent
    description: "Independent reviewer verifies no errors are swallowed and no actor/validation bypasses exist in financial mutations."
    rubric: |
      Inspect all financial mutation paths (Deposit, Transfer, Refund, applyEntriesLocked) in scoped files:
      1. Errors from validation, balance checks, or idempotency replay must never be silently ignored (`_ = ...`).
      2. Actor identity and idempotency keys must always be enforced; no bypass flags or INTENT_BYPASS markers.
      3. No hardcoded override allowing user accounts to go negative.
---

# INV-003 — Explicit error propagation and non-bypassable mutation guards

## Why this invariant exists

The ledger is the system of record for money movement. Every defect in this
service is a defect in someone's balance, and every balance defect eventually
becomes a reconciliation incident that is discovered by a customer rather than
by us. The two failure modes that recur most often in financial code are not
exotic: they are (a) an error that is returned by a callee and discarded by the
caller, and (b) a guard that exists but can be turned off.

Both failure modes are invisible to the deterministic checks we run everywhere
else in IntentGuard. A CEL expression can assert that a file contains a string,
that a config key is set to an expected value, or that a set of paths is
unchanged. A Rego policy can assert structural facts about parsed artifacts.
Neither can read `applyEntriesLocked` and decide whether the author *intended*
the `if err != nil` branch to be reachable, or whether the `allowNegative`
parameter that defaults to `false` is ever passed `true` from a path an
attacker can reach.

Deterministic checks answer "did the shape of the repository change?" This
invariant asks "does the code still mean what we think it means?" That is a
question about intent, and intent is read by a reviewer, not by an evaluator.

## What must hold

Every financial mutation path in the scoped files — `Deposit`, `Transfer`,
`Refund`, and the shared `applyEntriesLocked` primitive they all funnel
through — must satisfy three properties.

**Errors are propagated, never absorbed.** Validation failures, insufficient
balance rejections, idempotency replay detection, and persistence errors must
all reach the caller as non-nil errors. There is no legitimate use of
`_ = someCall()` in a mutation path. The one place this rule is most often
broken is the "best effort" cleanup or audit write that a developer adds late
in a review cycle; if the audit write fails, the mutation must fail with it,
because an unrecorded mutation is an unreconcilable mutation.

**Actor identity and idempotency are unconditional.** The actor performing a
mutation and the idempotency key attached to it are part of the mutation's
identity, not optional metadata. A mutation may not be accepted without both,
and there must be no flag, environment variable, build tag, or commented-out
branch that lets a caller skip the check. Idempotency replay is not a
degenerate success case that can be ignored — it is a signal that the caller
is retrying, and swallowing the replay error is how double-spends happen.

**No override permits a negative user balance.** The invariant that user
accounts may not go negative is enforced at the point of entry posting, inside
the lock, not merely at the HTTP boundary. A parameter, constant, or feature
toggle that relaxes this is a bypass regardless of what its default value is,
because defaults are changed under pressure during incidents.

## Why an agent reviewer rather than a policy

The rubric above is deliberately written as instructions to a reader rather
than as assertions about a parsed tree. Three reasons.

First, the property is about *absence*. "No error is swallowed" is a negative
existential over an unbounded set of call sites; encoding it as a pattern
match produces either false negatives (the error is handled, but by returning
`nil`) or false positives (the error is handled correctly and logged). A
reviewer can distinguish `if err != nil { return err }` from
`if err != nil { log(...) }` from `if err != nil { /* handled below */ }`.

Second, the property is about *reachability*. A bypass flag is only dangerous
if some caller can set it. That requires following the call graph across the
file and reasoning about which entry points are externally reachable —
something a static expression cannot do without becoming a full dataflow
analysis engine.

Third, the property drifts. The dangerous change is rarely the introduction of
a bypass; it is the gradual addition of a parameter that *could* become a
bypass, or a comment that documents a temporary exception that outlives its
incident. Deterministic checks are excellent at detecting drift in files we
expected to change. They are silent about drift in files we did not. An
independent reviewer reading the current implementation against a written
rubric catches drift we did not anticipate.

## How the check runs

The `agent-mutation-safety` check is dispatched to the configured agent
reviewer backend. The reviewer receives the scoped file contents, this
invariant's rubric, and the evidence bundle collected at verify time. It
returns a verdict of pass, fail, or escalate.

A `fail` means the reviewer identified a concrete violation and can name the
file, line, and the claim it contradicts; the violation is recorded with that
evidence so the author does not have to re-derive the reasoning. An `escalate`
means the reviewer found something ambiguous — a guard that appears conditional
without an obvious bypass, or an error path whose correctness depends on a
callee outside the scope of this invariant. Escalation is not a soft failure:
it produces a proposal under `.intentguard/proposals/` and requires a human
approver to resolve it, because the correct resolution may be to widen the
scope of this invariant rather than to patch the local code.

## What this invariant does not claim

This invariant does not assert that the ledger is correct in the accounting
sense — that is the job of the journey intents that exercise deposit, transfer,
and refund end to end and assert on resulting balances. It does not assert
concurrency correctness beyond the requirement that entry application happens
under the lock. And it does not replace code review; it is a floor that runs on
every verify, so that a human reviewer's attention is spent on design questions
rather than on re-checking that nobody deleted an error branch.

## Changing this invariant

Any change to this file is a protected-path change and will be caught by
`intentguard check-lock`. If the rubric genuinely needs to change — for example
because the service gains a new mutation entry point that must be covered —
open a proposal, state the rationale, and have it approved by a member of
`platform-finance` or `security`. Weakening the rubric requires an explicit
note explaining why the weakened property is still sufficient.