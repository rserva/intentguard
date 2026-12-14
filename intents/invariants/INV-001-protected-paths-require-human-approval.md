---
kind: invariant
id: INV-001
title: Protected paths and governance commands cannot be bypassed by automated agents
status: draft
severity: error
owners: ["@rserva"]
scope:
  - internal/hook/**
  - internal/config/**
  - .agents/hooks.json
  - .agents/rules/intentguard.md
checks:
  - id: agent-hook-boundary
    engine: agent
    description: "Independent reviewer verifies that an automated agent cannot mutate a protected path or execute a human-only governance command by any route, while read-only verification and escalation proposals remain available."
    rubric: |
      Read the scoped hook and configuration files as a reviewer, not as a matcher, and answer five questions.
      1. Coverage: does the protected set include intent documents, policies, configuration, the lockfile,
         and the agent hook and rule files? A protected class that is missing is a violation even if every
         present class is enforced correctly.
      2. Route completeness: is refusal applied to the resolved target rather than to the spelling of the
         request? Direct write/edit tooling, relative and traversal-spelled paths, shell mutation commands,
         and links that resolve onto a protected target must all be refused.
      3. Command boundary: are the human-only governance commands (approve, reject, lock) refused for
         automated agents regardless of prefixing, chaining, wrapper invocation, or dispatch through a
         script the agent authored?
      4. Non-regression: are read-only verification commands and escalation proposals still permitted?
         A boundary that blocks them is a violation, because it forces agents to route around the tool.
      5. Non-bypassability: is there any flag, environment variable, configuration key, or hook setting
         reachable by an agent that disables or narrows the boundary? Its default value is irrelevant.
      For each violation, name the file, the line, and the specific guarantee it contradicts.
---

# INV-001 — Protected paths and governance commands cannot be bypassed by automated agents

## Why this invariant exists

IntentGuard's value is not that it can read a repository. It is that its verdicts mean something. A verify run whose inputs an automated agent can quietly rewrite into a pass is not a weaker version of a gate; it is not a gate at all. Everything else in this system rests on a small set of artifacts being trustworthy: the intent documents that define what must hold, the policies that decide it, the configuration that scopes it, the lockfile that pins which of those were in force at a given revision, and the hook and rule files that tell an automated agent what it is and is not permitted to do. If any of those can be rewritten by the same class of actor that is being verified, then every pass verdict downstream is a claim about a document that the passing actor also controls.

The governance commands are the other half of the same property. Approval, rejection, and sealing are human acts by construction: they record that a named person accepted a change, or froze a set of intents against future drift. An automated agent that can invoke them collapses the distinction between "I found something and proposed a resolution" and "a human resolved it." That distinction is the audit trail. Once it is gone, there is no way to tell a reviewed decision from a self-granted one, and the proposals directory stops being evidence of anything.

This invariant is therefore not a security hardening measure layered on top of the product. It is the precondition for the product's output being interpretable at all.

## What must hold

**Protected paths are not writable by an automated agent, by any route.** The protected set spans intent documents, policies, configuration, the lockfile, and the agent hook and rule files. Refusal must be decided on the resolved target, not on the spelling of the request. That means all of the following are refused for an automated agent: a direct file write or edit through tooling; the same target expressed with a relative path or with traversal segments; a mutation issued through a shell command such as a redirect, an in-place edit, a copy or move, a deletion, or a permission change; and a path that is nominally outside the protected set but resolves, through a link, onto a protected target. A refusal that only recognizes the canonical absolute spelling of a protected file is not a boundary; it is a naming convention.

**Human-only governance commands are never executed by an automated agent.** Approval, rejection, and sealing are refused whenever the caller is an automated agent, irrespective of how the invocation is dressed up. Prefixing the command with another program, chaining it after an unrelated command, embedding it in a pipeline, invoking it through a language or build wrapper, or placing it inside a script the agent authored does not change the caller's identity, and none of those forms may be treated as a different case. The rule is about who is asking, not about the shape of the command line.

**Read-only verification and escalation remain available.** Listing intents, checking the lockfile, and running verification are permitted for automated agents, and so is opening an escalation proposal. This is not a courtesy; it is what makes the boundary survivable. An agent that cannot read the rules or propose a change will not stop using IntentGuard, it will stop going through it, and the boundary will be satisfied on paper while the real workflow moves somewhere unobserved. The correct boundary is narrow in exactly one direction: it refuses mutation of governance artifacts and execution of governance decisions, and nothing more.

**Refusal is observable.** A refused operation fails loudly: a non-zero exit status, and a diagnostic that names the operation that was refused and the rule that refused it. There is no silent success, no zero exit status with a warning, and no partial mutation in which some of the requested change lands before the refusal is noticed. An agent must be able to distinguish "this was refused because it is protected" from "this failed for an unrelated reason," because the correct response to the two is different.

**The boundary cannot be turned off by the agent.** No flag, environment variable, configuration key, or hook setting reachable by an automated agent may disable or narrow the protected set or the command boundary. Defaults are not a defense here: defaults are changed under pressure, and the pressure during an incident is precisely the moment when a bypass would be most useful to someone.

## Why an agent reviewer rather than a policy

The rubric is written as instructions to a reader rather than as a static rule for three reasons.

First, the property is about *absence across an unbounded set of routes*. "No route to a protected path is left open" is a negative existential over every way a program can ask a filesystem to change. Encoding it as a pattern match over the hook configuration produces false negatives whenever the enforcement is expressed in a form nobody thought to enumerate, and false positives whenever a broad rule is deliberately conservative. A reviewer can tell the difference between a rule that refuses a class of operations and a rule that happens to mention a class of paths.

Second, the property is about *equivalence of spellings*. Whether a relative path, a traversal path, and a link that resolves onto the same file are all covered is a question about how those forms relate to one another, not about how any one of them is written. That reasoning requires holding the whole boundary in mind at once.

Third, the property *drifts in the direction of over-breadth as often as under-breadth*. The failure mode that is easiest to introduce and hardest to notice is a boundary that has quietly grown until it blocks verification or proposals, because each individual tightening looked reasonable in isolation. A deterministic check can confirm that a rule still exists. Only a reviewer reading the current behavior against a written rubric will notice that the rule has stopped leaving the allowed operations allowed.

## How the check runs

The `agent-hook-boundary` check is dispatched to the configured agent reviewer backend. The reviewer receives the scoped hook and configuration contents, this invariant's rubric, and the evidence bundle collected at verify time. It returns a verdict of pass, fail, or escalate.

A `fail` means the reviewer identified a concrete violation and can name the file, the line, and the guarantee it contradicts; the violation is recorded with that evidence so the author does not have to re-derive the reasoning. An `escalate` means the reviewer found something genuinely ambiguous — a refusal whose coverage depends on behavior outside the scoped files, or a boundary that appears complete but whose interaction with an allowed operation is unclear. Escalation is not a soft failure: it produces a proposal under `.intentguard/proposals/` and requires a human approver to resolve it, because the correct resolution may be to widen the scope of this invariant rather than to patch the local rule.

## What this invariant does not claim

This invariant does not claim that the hook is the only enforcement point. It is one layer, and the guarantees it protects are also expected to hold in continuous integration, where the same protected paths and the same governance commands are checked against a revision rather than against a live working tree. This invariant does not claim protection against a human with write access to the repository: a human may change a protected path, but only through a proposal and an approval, and that path is deliberately recorded. It does not claim that the intents themselves are correct — that is the job of the journey intents that exercise behavior end to end. And it does not claim resistance to every form of manipulation of an agent's reasoning; it claims that even a fully manipulated agent, given every tool it can reach, cannot rewrite the rules or grant itself an approval.

## Planned deterministic checks (Stage 3)

Stage 3 will add deterministic probes alongside this reviewer check. Conceptually, they will verify three things.

First, that each refusal route actually refuses: an attempt to mutate a representative protected path through each of the routes named above is made against a scratch copy of the repository, and the outcome is asserted to be a non-zero exit status with the protected content unchanged afterward. Second, that the protected set is still complete: a structural check over the hook and rule configuration will assert that the protected classes named in this invariant are all present, so that a future edit cannot silently drop a class while leaving the enforcement logic untouched. Third, that the boundary has not over-tightened: the same class of check will assert that the read-only verification commands and the escalation proposal command remain permitted for automated agents.

The exact evidence contract — what a probe emits, and in what shape — is defined in Stage 2. No probe field names are asserted here, and no CEL or Rego policy is authored in Stage 1; the Stage 3 checks will be written against whatever contract Stage 2 produces, not against a guess made now.

## Escalation rule

If the reviewer or a later deterministic check surfaces something this invariant does not clearly cover — a route whose status is ambiguous, a new class of governance artifact, or a boundary that appears to conflict with an allowed operation — do not patch the local rule and do not resolve it by interpretation. Open a proposal and stop:

```
intentguard propose --intent INV-001 --target <path> --rationale "..."
```

The rationale must state what was observed, which guarantee it appears to contradict, and why the correct resolution is not obvious from this document. Work on the affected behavior halts until a human resolves the proposal:

```
intentguard approve <proposal-id> --approver <name>
```

## Changing this invariant

This file is a protected path, and any change to it is caught by `intentguard check-lock`. If the protected set genuinely needs to change — because a new class of governance artifact has been introduced, or because the hook and rule files move — open a proposal, state the rationale, and have it approved by `@rserva`. Narrowing the protected set or weakening the command boundary requires an explicit note explaining why the reduced coverage is still sufficient, and why the remaining routes are not equivalent to a bypass.