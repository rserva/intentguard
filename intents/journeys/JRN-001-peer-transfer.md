---
kind: journey
id: JRN-001
title: End-to-end peer transfer, idempotent retry, and refund
status: active
severity: error
owners: ["product-payments", "platform-finance"]
invariants: ["INV-001", "INV-002"]
scope:
  - "demo/ledger-service/*.go"
  - "demo/ledger-service/artifacts/journey_traces.json"
steps:
  - id: "step-1-create-accounts"
    actor: "journey:peer-transfer"
    action: "create accounts alice,bob"
    expects: "Two customer accounts, `alice` and `bob`, exist and are addressable by the ledger."
  - id: "step-2-deposit"
    actor: "journey:peer-transfer"
    action: "deposit 1000 into alice"
    expects: "A balanced two-entry transaction credits `alice` with 1000 and debits `system:treasury`; the idempotency key `idem-deposit-alice-001` is recorded."
  - id: "step-3-transfer"
    actor: "journey:peer-transfer"
    action: "transfer 350 from alice to bob"
    expects: "A balanced transfer moves 350 from `alice` to `bob` under idempotency key `idem-xfer-001` and is not a replay."
  - id: "step-4-retry-transfer"
    actor: "journey:peer-transfer"
    action: "retry transfer with key idem-xfer-001"
    expects: "The retry is detected as a replay of `tx-000002`, no additional transfer is written, and the transfer count stays at 1."
  - id: "step-5-refund"
    actor: "journey:peer-transfer"
    action: "refund transfer tx-000002"
    expects: "A balanced reversal transaction reverses `tx-000002` for 350 under idempotency key `idem-refund-001`."
  - id: "step-6-assert-final-state"
    actor: "journey:peer-transfer"
    action: "assert final balances and transaction counts"
    expects: "Final balances are `alice=1000`, `bob=0`, `system:cash_in=0`, `system:treasury=-1000`, with 3 transactions, 1 transfer, 1 deposit, and 1 refund."
checks:
  - id: "rego-peer-journey"
    engine: "rego"
    policy: "policies/jrn-001-peer-transfer.rego"
    description: "Verify all peer-transfer journey steps passed and final balances match deposit+transfer+refund."
  - id: "cel-journey-passed"
    engine: "cel"
    expr: 'has(evidence.runtime.journey_traces) && evidence.runtime.journey_traces.passed == true && evidence.runtime.journey_traces.transfers.exists(t, t.retried == true)'
    description: "Inline CEL check confirming journey passed and exercised an idempotent transfer retry."
---

# JRN-001 — End-to-end peer transfer, idempotent retry, and refund

## Why this journey exists

Money movement is the one part of the ledger service that users feel immediately and that
auditors reconstruct months later. This journey is the executable contract for the happy path
*and* for the two failure modes that most often turn into real incidents: a client that retries a
transfer it already sent, and a support agent that has to reverse one.

It is expressed as a journey rather than a set of unit tests because the guarantees we care about
are **cross-step**. A transfer that balances in isolation but double-posts on retry, or a refund
that reverses the wrong amount, is only visible when the whole sequence is replayed and the final
state is compared against the sum of its parts. That is exactly what
`demo/ledger-service/artifacts/journey_traces.json` records, and exactly what the checks below
assert.

This intent is `severity: error`. A failing step here is not a warning to triage later; it blocks
the change that caused it.

## The narrative

**Step 1 — Two people show up.** The journey begins by creating the customer accounts `alice` and
`bob`. Nothing is debited or credited yet; the accounts simply exist and are addressable. If this
step fails, every later step is meaningless, and the journey stops rather than continuing into a
half-initialized state.

**Step 2 — Alice is funded.** A deposit of `1000` is posted to `alice`, sourced from
`system:treasury`. The ledger records this as a balanced two-entry transaction: `alice` is credited
`1000`, `system:treasury` is debited `1000`, and the entries net to zero. The deposit is written
under idempotency key `idem-deposit-alice-001`, so a retried deposit request returns the original
transaction instead of minting money. This step is the first concrete exercise of **INV-001**
(every transaction is balanced) and **INV-002** (every idempotency key maps to at most one
transaction).

**Step 3 — Alice sends Bob 350.** The transfer moves `350` from `alice` to `bob` under
`idem-xfer-001`, producing `tx-000002`. The trace records `replayed: false`, which is the
important part: this is a genuine first attempt, not a replay of something already committed. After
this step `alice` holds `650` and `bob` holds `350`.

**Step 4 — The network times out, and the client retries.** This is the step the journey exists
for. The same request is sent again with the same idempotency key `idem-xfer-001`. The ledger must
recognize the key, return the *existing* transaction `tx-000002`, mark the response as a replay, and
write **nothing new**. The trace asserts `replayed: true`, `duplicate_of: "tx-000002"`, and
`transfer_count: 1`. If the transfer count ever exceeds one for a single idempotency key, the
journey fails and the change is blocked — a duplicate post is a correctness bug, not a performance
issue.

**Step 5 — Support reverses it.** A refund is issued against `tx-000002` under
`idem-refund-001`, producing `tx-000003`. The refund is itself a balanced two-entry transaction
that reverses the original transfer, so `alice` is made whole and `bob` gives back the `350`. The
refund references the transaction it reverses rather than recomputing an amount, which is what keeps
partial-refund arithmetic from drifting.

**Step 6 — The books are checked.** The journey closes by asserting the final state as a whole:

| Account | Balance |
| --- | --- |
| `alice` | `1000` |
| `bob` | `0` |
| `system:cash_in` | `0` |
| `system:treasury` | `-1000` |

and the transaction counts: `3` transactions total, `1` transfer, `1` deposit, `1` refund. The
balances must reconcile to the deposit plus the transfer plus the refund, and the transfer count
must still be `1` despite the retry in step 4. A journey that "passes" its individual steps but
fails this reconciliation is treated as a failure, because the reconciliation is the invariant.

## How this is verified

Two checks run against the evidence bundle produced by the journey harness.

**`rego-peer-journey`** (`policies/jrn-001-peer-transfer.rego`) is the structural check. It walks
every step in `evidence.runtime.journey_traces.steps` and requires each one to report
`status == "pass"`, then recomputes the expected final balances from the deposit, transfer, and
refund amounts and compares them to `evidence.runtime.journey_traces.final_balances`. It also
requires the transfer count to be exactly `1`. This is the check that catches a journey that
silently skipped a step or that produced balances which do not add up.

**`cel-journey-passed`** is the fast, inline assertion. It confirms three things in one expression:
that journey traces are present in the evidence at all, that the run reports `passed == true`, and
that the trace actually contains a transfer flagged `retried == true`. The third clause matters
more than it looks — a journey that "passes" without ever exercising the retry path has not proven
idempotency, it has simply not tested it. Treating that as a failure keeps the retry guarantee from
rotting quietly.

## Failure and escalation semantics

When a check fails, the outcome depends on *why* it failed.

- **Implementation regression.** If the code no longer satisfies the journey — a retry double-posts,
  a refund reverses the wrong amount, balances fail to reconcile — the check fails with
  `requires_intent_change: false`. The correct response is to fix the code. The intent is not
  negotiable and no proposal is opened automatically.

- **The intent itself is wrong.** If the product genuinely changed — refunds are now partial, a new
  fee account joins the flow, the retry contract moved from "return the original transaction" to
  "return a conflict" — then the journey document and its policy are what need to change. In that
  case the check escalates: `intentguard propose` opens a proposal under
  `.intentguard/proposals/` capturing the intent ID, the target path, the rationale, the current
  lock SHA-256, and a diff preview. The proposal stays `open` until a human runs
  `intentguard approve <id> --approver <name>` or `intentguard reject <id> --reviewer <name>
  --reason <msg>`. Approving applies the change, refreshes `intent.lock.json`, and records the
  decision in the audit log. Rejecting leaves the intent intact and the original failure standing.

- **Missing evidence.** If the journey harness did not run, or the traces file is absent, the check
  does not pass by default. Absent evidence is an error, not a pass.

Because `intentguard.yaml` protects `intents/**` and `policies/**`, editing this file or its Rego
policy without going through the proposal flow will be caught by `intentguard check-lock` and
blocked by the pre-tool-use hook. That is deliberate: the journey is the contract, and the contract
changes by review, not by accident.

## Related intents

- **INV-001** — every ledger transaction is balanced (entries net to zero).
- **INV-002** — every idempotency key maps to at most one committed transaction.