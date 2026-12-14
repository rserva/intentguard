---
kind: invariant
id: INV-001
title: Double-entry conservation and non-negative user balances
status: active
severity: error
owners: ["platform-finance", "@rserva"]
scope:
  - "demo/ledger-service/*.go"
  - "demo/ledger-service/artifacts/ledger_snapshot.json"
checks:
  - id: cel-double-entry
    engine: cel
    policy: policies/inv-001-balance.cel
    description: "Every transaction has >=2 non-zero entries summing to zero, and no user account has a negative balance."
---

# INV-001 — Double-entry conservation and non-negative user balances

## The invariant

The ledger is a **double-entry** system. Every state change is recorded as a
transaction, and every transaction is a *balanced* set of entries:

1. **At least two entries.** A transaction must post to two or more accounts.
   A single-entry "adjustment" is not a transaction; it is an untracked edit.
2. **No zero entries.** Each entry's `delta` must be non-zero. A zero-delta
   entry is noise that hides a missing leg and makes the entry count
   meaningless.
3. **Sum to zero.** The sum of all `delta` values in a transaction must be
   exactly `0`. Money is never created or destroyed by a transaction; it is
   only moved between accounts.
4. **User accounts never go negative.** Any account whose `id` does **not**
   begin with `system:` must satisfy `balance >= 0` at every point in the
   ledger's history, not merely at the final snapshot.

The snapshot in `demo/ledger-service/artifacts/ledger_snapshot.json` is the
observable artifact these rules are checked against; the Go sources under
`demo/ledger-service/*.go` are the code paths that are allowed to produce it.

## Why `system:*` accounts may go negative

`system:`-prefixed accounts are **mint/burn accounts**. They are the only
places in the ledger where the total quantity of money is allowed to change,
and they exist precisely so that rule 3 above can hold without exception.

- `system:treasury` is the **primary mint/burn** leg. When a deposit occurs,
  value enters the user ledger by debiting `system:treasury`; when value is
  withdrawn or settled out, it is reconciled here.
- `system:cash_in` is an optional **alternate funding source** with the same
  system-account semantics.

Because these accounts are the system's balance sheet against the outside
world, their balances are *expected* to be negative — a negative treasury
balance simply records that more value has been issued to users than has been
withdrawn. In the current snapshot, `system:treasury` sits at `-1000` while
`alice` holds `+1000`; the two legs cancel, and the invariant holds.

Treating `system:*` accounts as subject to the non-negativity rule would be a
category error: it would make every deposit impossible to express, and would
force the implementation to "balance" a deposit by inventing a spurious
counter-entry against a user account.

Conversely, **user accounts have no such escape hatch.** A user account going
negative means the system has spent money it does not have — an overdraft that
no mint leg is backing. That is a correctness failure, not a modeling choice.

## What this invariant is *not*

- It does not require accounts to be non-empty or to have been seen before.
- It does not constrain transaction ordering, idempotency keys, or reversal
  chains. Reversals (`reversed_tx_id`) are a separate concern; a refund is
  itself a balanced transaction and is checked on its own terms.
- It does not require the ledger to reconcile against any external system.

## Escalation rule

This invariant is **not** to be relaxed by an agent, a hook, or a code change.

If an agent concludes that INV-001 must change — for example, because a new
feature appears to require a negative user balance, or because a new class of
system account is needed — the agent **must not** edit this file, the CEL
policy, or the ledger implementation to make the check pass. Instead it must:

1. Run `intentguard propose --intent INV-001 --target <path> --rationale "..."`
   to open a proposal capturing the proposed change and its justification.
2. Stop, and leave the check failing (or escalating) until a human owner
   listed above approves or rejects the proposal.

A failing INV-001 check is a **hard stop**. The correct outcome of an
unresolvable conflict with this invariant is a blocked change and a written
proposal — never a weakened invariant.