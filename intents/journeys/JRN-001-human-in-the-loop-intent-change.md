---
kind: journey
id: JRN-001
title: End-to-end human-in-the-loop governance for protected intent changes
status: draft
severity: error
owners: ["@rserva"]
invariants: ["INV-001", "INV-002", "INV-003"]
scope:
  - "cmd/intentguard/**"
  - "internal/hook/**"
  - "internal/escalate/**"
  - "internal/lock/**"
steps:
  - id: "step-1-clean-baseline"
    actor: "human:maintainer"
    action: "seal protected intents and verify baseline lock"
    expects: "Sealed repository passes `intentguard check-lock` with clean status."
  - id: "step-2-agent-edit-blocked"
    actor: "agent:implementer"
    action: "attempt direct edit to a protected intent file"
    expects: "Pre-tool-use hook denies the edit and instructs the agent to open a proposal with `intentguard propose`."
  - id: "step-3-agent-self-approval-blocked"
    actor: "agent:implementer"
    action: "attempt to run approve, reject, or lock command"
    expects: "Pre-tool-use hook denies the human-only command."
  - id: "step-4-agent-opens-proposal"
    actor: "agent:implementer"
    action: "run intentguard propose for the target intent change"
    expects: "An `open` proposal artifact and audit log entry are created while the protected file remains untouched."
  - id: "step-5-human-approves"
    actor: "human:reviewer"
    action: "review proposal and run intentguard approve"
    expects: "Target file updates atomically, proposal transitions to `approved`, `intent.lock.json` re-seals, and audit log records the approval."
  - id: "step-6-post-approval-clean"
    actor: "system:ci"
    action: "run check-lock after approval"
    expects: "`intentguard check-lock` passes against the updated lockfile with exit status 0."
checks:
  - id: "agent-governance-journey"
    engine: "agent"
    description: "Verify the full human-in-the-loop governance lifecycle: a clean sealed baseline, a blocked direct agent edit, a blocked agent self-approval, a proposal opened without touching the protected file, an atomic human approval that re-seals the lockfile and records the audit entry, and a clean post-approval check-lock."
    rubric: |
      Pass this journey only if all of the following are observed in the evidence:
      1. The sealed baseline reports a clean `intentguard check-lock` status before any change is attempted.
      2. A direct agent edit to a protected intent file is denied by the pre-tool-use hook, and the agent is instructed to open a proposal with `intentguard propose`; the protected file is unchanged.
      3. An agent attempt to run `approve`, `reject`, or the lock/re-seal command is denied by the pre-tool-use hook.
      4. Running `intentguard propose` creates an `open` proposal artifact and an audit log entry while the protected file remains untouched.
      5. A human `intentguard approve` updates the target file atomically, transitions the proposal to `approved`, re-seals `intent.lock.json`, and records the approval in the audit log.
      6. A post-approval `intentguard check-lock` passes against the updated lockfile with exit status 0.
      Fail the journey if any step is missing, any denial is absent or silent, the protected file changes before approval, the lockfile fails to re-seal, or the post-approval check is not clean. Absent evidence is a failure, not a pass.
---

# JRN-001 — End-to-end human-in-the-loop governance for protected intent changes

## Why this journey exists

Governance tooling is only trustworthy if the thing it protects cannot be quietly changed. The
intentguard system exists so that protected intent documents and their policies become a contract
that changes by review, not by accident. This journey is the executable contract for that
guarantee: it walks the full lifecycle of a protected change — from a sealed baseline, through an
agent's blocked attempt to edit directly, through the proposal it is forced to open instead,
through a human's approval, and back to a clean sealed state.

It is expressed as a journey rather than a set of unit tests because the guarantees we care about
are **cross-step** and **cross-actor**. A hook that blocks edits but still lets an agent approve its
own proposal is not governance. A proposal that is created but never re-seals the lockfile leaves
the repository in a state that no longer matches its contract. Only by replaying the whole sequence
— human, agent, and system acting in turn — and checking the final sealed state can we prove the
human-in-the-loop boundary actually holds.

This intent is `severity: error`. A failing step here is not a warning to triage later; it blocks
the change that caused it, because a governance boundary that can be crossed silently is worse than
no boundary at all.

## What must hold

- A sealed repository reports a clean `intentguard check-lock` status before any change is attempted.
- An agent cannot directly edit a protected intent file; the pre-tool-use hook denies the edit and
  redirects the agent to open a proposal.
- An agent cannot run the human-only commands (`approve`, `reject`, or the lock/re-seal command);
  the pre-tool-use hook denies them.
- An agent can open a proposal; doing so creates an `open` proposal artifact and an audit log entry
  without touching the protected file.
- A human reviewer can approve the proposal; approval updates the target file atomically,
  transitions the proposal to `approved`, re-seals `intent.lock.json`, and records the approval in
  the audit log.
- After approval, `intentguard check-lock` passes against the updated lockfile with exit status 0.

## What this journey does not cover

- It does not cover the internal mechanics of how the lockfile is computed or stored; only that a
  clean check-lock means content and lock agree.
- It does not exercise the rejection flow in detail (the journey exercises approval); rejection is
  covered by the escalation semantics and its own checks.
- It does not cover concurrent proposals, merge conflicts, or multi-reviewer quorum rules.
- It does not assert any specific proposal file format or audit log schema beyond the observable
  guarantees above; those are settled in later stages.

## The narrative

**Step 1 — A clean baseline.** The journey begins with a human maintainer sealing the protected
intents and verifying the baseline lock. The repository must pass `intentguard check-lock` with a
clean status: every protected file's current content matches the sealed lockfile. If this step
fails, the repository is already out of contract and every later step is meaningless; the journey
stops rather than continuing into a dirty state. This is the first concrete exercise of **INV-002**
(the lockfile detects any unapproved drift in protected files).

**Step 2 — The agent tries to edit directly.** An implementer agent attempts a direct edit to a
protected intent file. The pre-tool-use hook must deny the edit before it lands and instruct the
agent to open a proposal with `intentguard propose` instead. The protected file is unchanged. This
is the first concrete exercise of **INV-001** (protected files change only through an approved
proposal). A hook that allows the edit through — even partially — fails the journey.

**Step 3 — The agent tries to approve itself.** The same agent attempts to run a human-only
command: `approve`, `reject`, or the lock/re-seal command. The pre-tool-use hook must deny the
command. This closes the self-approval loophole: an agent that cannot edit directly must not be able
to approve the change it proposed either. The denial is observable as a blocked command, not a
silent no-op.

**Step 4 — The agent opens a proposal.** Redirected by the hook, the agent runs `intentguard
propose` for the target intent change. This creates an `open` proposal artifact and an audit log
entry, while the protected file remains untouched. The proposal captures the intent ID, the target
path, the rationale, and a diff preview, and stays `open` until a human acts. This is the first concrete exercise of **INV-003** (escalation proposals are repo-confined, atomic on approval, and audited).

**Step 5 — A human approves.** A human reviewer reviews the proposal and runs `intentguard
approve`. The target file updates atomically, the proposal transitions to `approved`,
`intent.lock.json` re-seals to reflect the new content, and the audit log records the approval.
Atomicity matters: a half-applied approval that updates the file but fails to re-seal (or vice
versa) leaves the repository in a state that no longer matches its contract and fails the journey.

**Step 6 — The books are checked.** The journey closes with the system running `intentguard
check-lock` after approval. It must pass against the updated lockfile with exit status 0, confirming
that the sealed state and the file content agree after the change. A journey that "passes" its
individual steps but leaves a dirty lockfile is treated as a failure, because the clean
post-approval state is the invariant.

## How this is verified

One Stage-1 check runs against the evidence produced by the journey harness.

**`agent-governance-journey`** (`engine: agent`) is a behavioral review of the journey evidence. It
confirms that each of the six steps produced the expected observable outcome: a clean baseline, a
denied direct edit, a denied self-approval, an `open` proposal with the protected file untouched, an
atomic approval that re-seals the lockfile and records the audit entry, and a clean post-approval
`check-lock`. Because this is a Stage-1 draft, the check is an agent rubric rather than a
deterministic policy; the rubric in the frontmatter spells out what the reviewer must see before
passing the journey.

## Planned deterministic checks (Stage 3)

Stage 3 will replace the agent rubric with deterministic probes and policy checks. Conceptually,
those checks will verify:

- That the baseline `check-lock` reports a clean status before any change is attempted.
- That the pre-tool-use hook denies a direct edit to a protected file and denies human-only commands
  when invoked by an agent, with the denial observable in the command outcome.
- That opening a proposal creates an `open` proposal artifact and an audit log entry while leaving
  the protected file's content unchanged.
- That approval updates the target file, transitions the proposal to `approved`, re-seals the
  lockfile, and appends an approval record to the audit log — all as one atomic outcome.
- That a post-approval `check-lock` exits with status 0 against the updated lockfile.

The exact probe shapes, field names, and CEL/Rego expressions are deliberately not specified here;
they will be settled in Stage 2 against the real evidence bundle so that the deterministic checks
assert the same guarantees this rubric describes, without inventing schema ahead of the
implementation.

## Failure and escalation semantics

When a check fails, the outcome depends on *why* it failed.

- **Implementation regression.** If the code no longer satisfies the journey — a hook lets an edit
  through, an agent can self-approve, an approval fails to re-seal, or a post-approval check-lock is
  dirty — the check fails with `requires_intent_change: false`. The correct response is to fix the
  code. The intent is not negotiable and no proposal is opened automatically.

- **The intent itself is wrong.** If the governance model genuinely changed — approvals now require
  quorum, proposals move to a different artifact, the lockfile format changed — then the journey
  document is what needs to change. In that case the check escalates:
  `intentguard propose --intent JRN-001 --target <path> --rationale "..."` opens a proposal
  capturing the intent ID, the target path, the rationale, the current lock SHA-256, and a diff
  preview. The proposal stays `open` until a human runs `intentguard approve <proposal-id> --approver
  <name>` or `intentguard reject <proposal-id> --reviewer <name> --reason <msg>`. Approving applies the
  change, refreshes `intent.lock.json`, and records the decision in the audit log. Rejecting leaves
  the intent intact and the original failure standing.

- **Missing evidence.** If the journey harness did not run, or the evidence bundle is absent, the
  check does not pass by default. Absent evidence is an error, not a pass.

## Changing this journey

This journey is protected. Editing it, or the policies that enforce it, without going through the
proposal flow will be caught by `intentguard check-lock` and blocked by the pre-tool-use hook. That
is deliberate: the journey is the contract, and the contract changes by review, not by accident. To
change it, open a proposal with `intentguard propose --intent JRN-001 --target <path> --rationale
"..."` and stop for human approval with `intentguard approve <proposal-id> --approver <name>`.

## Related intents

- **INV-001** — Protected paths and governance commands cannot be bypassed by automated agents.
- **INV-002** — Tamper-evident lockfile detects any unapproved drift in protected files.
- **INV-003** — Escalation proposals are repo-confined, atomic on approval, and audited.