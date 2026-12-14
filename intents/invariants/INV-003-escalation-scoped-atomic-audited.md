---
kind: invariant
id: INV-003
title: Escalation proposals are repo-confined, atomic on approval, and audited
status: draft
severity: error
owners: ["@rserva"]
scope:
  - internal/escalate/**
  - cmd/intentguard/**
checks:
  - id: agent-escalation-safety
    engine: agent
    description: "Independent reviewer verifies that escalation proposals are confined to the repository, applied atomically on approval, and fully audited."
    rubric: |
      Inspect the escalation and proposal-handling paths in the scoped files:
      1. Opening a proposal must never mutate the target protected file; the proposal must name the intent ID, target path, rationale, and a diff preview.
      2. Paths outside the repository, symlinks escaping the repository, and targets outside configured protected paths must be rejected; proposal identifiers must not be usable for path traversal.
      3. Human approval must atomically update the target file, mark the proposal approved, and re-seal the lockfile — or roll back both the target file and proposal status if sealing or writing fails. Rejection must leave protected files untouched and record the rejection.
      4. Every proposal creation, approval, rejection, and lockfile seal must append an entry to the repository audit log.
---

# INV-003 — Escalation proposals are repo-confined, atomic on approval, and audited

## Why this invariant exists

The escalation mechanism is the only sanctioned way to change a protected file. Every other path that touches a protected file is a violation; the proposal is the one door that is supposed to open. That makes the proposal mechanism the load-bearing wall of the entire protection model. If the door is unsafe — if it can be pointed outside the repository, if it mutates the target before a human has approved anything, or if it applies a change halfway and leaves the tree in a state no later check can reconcile — then the protection it exists to enforce is illusory.

The failure modes here are not exotic. A proposal that resolves a path outside the repository is a write primitive that bypasses every guard we have. A proposal that writes the target file at creation time is a bypass of human approval, because the change has already landed before anyone reviewed it. A proposal that updates the target but fails to re-seal `intent.lock.json` leaves the repository in a state where the lock no longer describes what is on disk, and the next verify will either fail confusingly or, worse, pass while the protection is silently broken.

Deterministic checks answer "did the shape of the repository change?" This invariant asks "does the escalation machinery still enforce the boundary it claims to enforce?" That is a question about ordering, confinement, and atomicity — properties a reviewer reads, not an evaluator computes.

## What must hold

Every escalation path in the scoped files must satisfy four properties.

**Opening a proposal never mutates the target.** A proposal is a request, not an application. When a proposal is opened it must record the intent ID it references, the target path it proposes to change, the rationale for the change, and a preview of the diff it would apply — and it must leave the target file exactly as it was. The moment a proposal writes to its target before approval, the human approval step becomes decorative.

**Paths are confined to the repository and to protected targets.** A proposal must be rejected if its target resolves to a path outside the repository, if it traverses a symlink that escapes the repository, or if the target is not one of the configured protected paths. Proposal identifiers must not be usable as path components: a crafted identifier must not be able to walk out of the proposal directory or reach an arbitrary file. Confinement must be checked against the resolved path, not the requested string, so that a symlink cannot smuggle a write past the boundary.

**Approval is atomic, or it does not happen.** When a human approves a proposal, the target file update, the proposal status transition to `approved`, and the re-sealing of `intent.lock.json` must succeed together or not at all. If sealing or writing fails partway, both the target file and the proposal status must be rolled back to their pre-approval state, leaving no half-applied change and no proposal marked approved against an unsealed lock. Rejection is the clean case: it must leave every protected file untouched and record the proposal as `rejected`.

**Every state change is audited.** Proposal creation, approval, rejection, and each lockfile seal must append an entry to the repository audit log. The audit log is the only durable record of who asked for a protected change, who approved it, and when the lock was last re-sealed. A proposal lifecycle step that is not audited is a step that cannot be reconstructed after an incident.

## Why an agent reviewer rather than a policy

The rubric above is written as instructions to a reader rather than as assertions about a parsed tree, for three reasons.

First, the property is about *ordering*. "The target is not mutated before approval" is a claim about the sequence of side effects across multiple code paths. A static expression can assert that a file contains a write call; it cannot assert that the write call is unreachable until after an approval gate. Only a reader can follow the control flow and decide whether the ordering holds.

Second, the property is about *confinement under indirection*. Whether a path escapes the repository depends on how symlinks are resolved, where the proposal directory sits relative to the repository root, and whether identifiers are sanitized before being joined into a path. That is a dataflow question across the file, not a pattern match.

Third, the property is about *atomicity under failure*. The dangerous change is rarely the introduction of a non-atomic approval; it is the addition of a new step between the target write and the lock seal that can fail, leaving the two out of sync. Deterministic checks are excellent at detecting drift in files we expected to change. They are silent about drift in files we did not. An independent reviewer reading the current implementation against a written rubric catches drift we did not anticipate.

## How the check runs

The `agent-escalation-safety` check is dispatched to the configured agent reviewer backend. The reviewer receives the scoped file contents, this invariant's rubric, and the evidence bundle collected at verify time. It returns a verdict of pass, fail, or escalate.

A `fail` means the reviewer identified a concrete violation and can name the file, the line, and the claim it contradicts; the violation is recorded with that evidence so the author does not have to re-derive the reasoning. An `escalate` means the reviewer found something ambiguous — a confinement check that appears to resolve symlinks after the boundary test, or an approval path whose rollback depends on a callee outside the scope of this invariant. Escalation is not a soft failure: it produces a proposal under `.intentguard/proposals/` and requires a human approver to resolve it, because the correct resolution may be to widen the scope of this invariant rather than to patch the local code.

## Planned deterministic checks (Stage 3)

Stage 3 will add deterministic probes that complement, not replace, the agent reviewer. Conceptually these probes will verify:

- That opening a proposal produces a proposal artifact and leaves the target file's content and modification state unchanged, observable by comparing the target before and after the proposal-open command.
- That a proposal whose target resolves outside the repository, through an escaping symlink, or to a non-protected path is rejected with a non-zero exit and no file written.
- That a successful approval updates the target, marks the proposal approved, and re-seals the lockfile in a single observable transaction, and that a forced failure during sealing leaves the target and proposal status rolled back to their prior state.
- That each lifecycle event — creation, approval, rejection, and seal — appends a corresponding entry to the repository audit log.

These probes will be expressed as CEL or Rego policies over the probe evidence collected at verify time. The exact probe field names and policy shapes are deliberately not specified here; they will be defined in Stage 2 against the actual evidence schema, and this invariant's rubric will not be weakened to accommodate them.

## What this invariant does not claim

This invariant does not assert that a proposed change is correct, desirable, or consistent with the intent it references — that is the human approver's judgment, and the proposal mechanism exists precisely to surface the change for that judgment. It does not assert that the audit log is tamper-evident beyond the requirement that entries are appended. And it does not replace code review; it is a floor that runs on every verify, so that a human reviewer's attention is spent on whether a proposed change should be made rather than on re-checking that the proposal machinery cannot write outside the repository.

## Escalation rule

If a change to a protected file is genuinely required, do not edit the protected file directly. Open a proposal:

```
intentguard propose --intent <ID> --target <path> --rationale "..."
```

The proposal will record the intent ID, target path, rationale, and diff preview, and will leave the target file untouched. Then stop and wait for human approval:

```
intentguard approve <ID> --approver <name>
```

Approval applies the change atomically and re-seals the lockfile; rejection records the decision and leaves protected files untouched. Do not proceed past this point without a named human approver.

## Changing this invariant

Any change to this file is a protected-path change and will be caught by `intentguard check-lock`. If the rubric genuinely needs to change — for example because the escalation mechanism gains a new lifecycle step that must be covered — open a proposal, state the rationale, and have it approved by a member of the owning group. Weakening the rubric requires an explicit note explaining why the weakened property is still sufficient.