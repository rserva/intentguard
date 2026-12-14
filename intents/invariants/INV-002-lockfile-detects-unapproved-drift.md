---
kind: invariant
id: INV-002
title: Tamper-evident lockfile detects any unapproved drift in protected files
status: draft
severity: error
owners: ["@rserva"]
scope: ["internal/lock/**", "cmd/intentguard/**"]
checks:
  - id: agent-lockfile-integrity
    engine: agent
    description: "Independent reviewer verifies that the lockfile records a digest for every protected file, that unapproved drift and escaping symlinks are detected, and that re-sealing remains a human-only action."
    rubric: |
      Inspect the lockfile sealing and verification behavior across the scoped files:
      1. When a human reviewer seals the lockfile, every protected file in the repository except the lockfile itself must have its cryptographic digest recorded.
      2. Any unapproved addition, modification, or deletion of a protected file must cause lock verification to fail with the lock-mismatch exit status.
      3. Any symlink under a protected path that resolves outside the repository root must be treated as drift and cause verification to fail.
      4. Re-sealing the lockfile must be a human-only action; automated or agent-driven re-sealing is not permitted.
      5. Verification must recover cleanly once a human seals the intended change or reverts the drift.
---

# INV-002 — Tamper-evident lockfile detects any unapproved drift in protected files

## Why this invariant exists

The lockfile is the boundary between "what a human approved" and "what the
repository currently contains." IntentGuard's whole value proposition is that a
set of protected files cannot change without a human reviewer sealing that
change. If that boundary can be crossed silently — a protected file edited,
added, or removed without the lockfile noticing — then every other guarantee
IntentGuard makes is decorative. The lockfile is the thing that makes the rest
of the system's approvals mean something.

The failure modes here are subtle because they are about completeness rather
than correctness. A digest can be computed correctly for the files that are
present and still miss a file that was added. A verification can pass for the
files it knows about and still miss a file that was deleted. A symlink can
point at a legitimate-looking path and still resolve outside the repository
root, smuggling in content the lockfile never saw. None of these are bugs in
the sense of a crash; they are gaps in the guarantee, and gaps in a security
boundary are exactly as dangerous as a broken lock.

## What must hold

The lockfile and the verification paths that consult it must satisfy four
properties.

**Every protected file is recorded, except the lockfile itself.** When a human
reviewer seals the lockfile, the sealing operation must walk the set of
protected paths and record a cryptographic digest for each protected file that
exists. The lockfile is the only file excluded from its own digest set; every
other protected file must appear. A protected file that exists on disk but has
no recorded digest is a gap in the guarantee, and the sealing operation must
not produce a lockfile that silently omits it.

**Unapproved drift is detected, in all three directions.** An addition, a
modification, and a deletion are three distinct ways the repository can drift
from what was approved, and the lockfile must catch all of them. A protected
file whose contents no longer match its recorded digest is a modification. A
protected file that has been removed is a deletion. A protected file that has
appeared where none was recorded is an addition. Each of these must cause lock
verification — both the dedicated lock check and the full verify run — to fail
with the lock-mismatch exit status, unless lock verification has been explicitly
skipped by the operator.

**Symlinks that escape the repository root are drift.** A symlink under a
protected path is only safe if it resolves to a location inside the repository.
A symlink that resolves outside the repository root is treated as drift and
causes verification to fail, because it is a channel through which content the
lockfile never saw can be introduced into a protected path. The guarantee is
about the resolved target, not the literal link text.

**Re-sealing is a human-only action.** The operation that rewrites the
lockfile to match the current state of the repository is reserved for a human
reviewer. Verification must recover cleanly once that human has either sealed
the intended change or reverted the drift; it must not recover on its own, and
it must not be recoverable by an automated path that never involved a person.

## Why an agent reviewer rather than a policy

The rubric above is written as instructions to a reader rather than as
assertions about a parsed tree, for three reasons.

First, the property is about *completeness over an unbounded set*. "Every
protected file has a recorded digest" is a universal quantification over a set
that changes as the repository changes. A deterministic expression can check
that a particular file is present in the lockfile, but it cannot assert that no
protected file is missing without enumerating the protected set at verify time
and comparing — which is exactly the logic under test, not a check on it.

Second, the property is about *resolution semantics*. Whether a symlink escapes
the repository root depends on where the link resolves after following the
filesystem, not on what the link's stored text says. Reasoning about resolved
targets across a protected path is a filesystem walk with escape analysis, not
a pattern match.

Third, the property is about *who performed the action*. The distinction
between "a human sealed this" and "something automated rewrote this" is not
visible in the lockfile's contents at all; it is visible in the code path that
produced the seal. An independent reviewer reading the sealing and verification
logic can tell whether re-sealing is genuinely gated behind a human action,
whereas a policy evaluating the lockfile's bytes cannot.

## How the check runs

The `agent-lockfile-integrity` check is dispatched to the configured agent
reviewer backend. The reviewer receives the scoped file contents, this
invariant's rubric, and the evidence bundle collected at verify time. It returns
a verdict of pass, fail, or escalate.

A `fail` means the reviewer identified a concrete violation and can name the
file, the behavior, and the claim it contradicts — for example, a protected file
with no recorded digest, a verification path that swallows a mismatch, or a
re-seal reachable without a human. The violation is recorded with that evidence
so the author does not have to re-derive the reasoning. An `escalate` means the
reviewer found something ambiguous — a digest comparison whose correctness
depends on a filesystem behavior outside the scope of this invariant, or a
sealing path whose human-gating is indirect. Escalation is not a soft failure:
it produces a proposal under `.intentguard/proposals/` and requires a human
approver to resolve it, because the correct resolution may be to widen the
scope of this invariant rather than to patch the local code.

## What this invariant does not claim

This invariant does not assert that the protected files are correct in any
semantic sense — that is the job of the journey intents that exercise the
behavior those files implement. It does not assert anything about files outside
the protected set, and it does not replace code review; it is a floor that runs
on every verify, so that a human reviewer's attention is spent on design
questions rather than on re-checking that nobody slipped a file past the
lockfile.

## Planned deterministic checks (Stage 3)

Stage 3 will add deterministic probes that complement this agent review.
Conceptually, those probes will verify that the sealing operation records a
digest for every protected file present at seal time, that a verification run
against a deliberately drifted repository exits with the lock-mismatch status,
and that a symlink resolving outside the repository root is rejected. The exact
probe inputs and CEL/Rego expressions will be designed in Stage 2, once the
evidence bundle's shape is fixed; this draft deliberately does not invent probe
field names ahead of that stage. The agent check above remains the authority on
the properties that deterministic probes cannot express — completeness over an
unbounded set, resolution semantics, and human-gating of re-seal.

## Escalation rule

If this invariant's rubric needs to change — for example because the protected
set gains a new category of path that must be covered, or because the
verification flow gains a new way to skip lock checking that must be constrained
— do not edit this file directly. Open a proposal with:

```
intentguard propose --intent INV-002 --target <path> --rationale "..."
```

and stop for human approval. The proposal is resolved only when a human runs:

```
intentguard approve <proposal-id> --approver <name>
```

Weakening the rubric requires an explicit note explaining why the weakened
property is still sufficient to keep the lockfile a trustworthy boundary.

## Changing this invariant

Any change to this file is a protected-path change and will be caught by
`intentguard check-lock`. If the rubric genuinely needs to change, open a
proposal, state the rationale, and have it approved by the owner listed above.
The lockfile's integrity is the foundation every other IntentGuard guarantee
rests on; changes to this invariant are held to the same standard as changes to
the code it protects.