# IntentGuard

**IntentGuard keeps human-written intent honest.**

Intent documents live in `intents/**/*.md` as reviewed Markdown with YAML frontmatter — **Invariants** ("money is never a float") and **User Journeys** ("a deposit settles to the available balance"). Each intent is backed by an executable check in **CEL**, **Rego (OPA v1)**, or an **Independent Agent Reviewer**, evaluated against a real **Evidence Bundle** captured from the running system, the test suite, and the repository diff.

When an agent (or a human) needs to change protected intent, policy, or lock material, IntentGuard does not let it slide. It opens a **proposal**, blocks the write through the **Antigravity `PreToolUse` hook**, and gates the change behind an explicit **human `approve` / `reject`**. A SHA-256 **tamper lock** proves nothing protected drifted silently.

```
go install github.com/rserva/intentguard/cmd/intentguard@latest
```

---

## Why

Agents are fast at writing code and unreliable at preserving *why* the code looks the way it does. IntentGuard attacks that gap from three directions:

| Problem | IntentGuard answer |
| --- | --- |
| Intent lives in chat history and gets lost | Prose intents committed as Markdown with YAML frontmatter in `intents/**/*.md`, owned and reviewed like code |
| "It passes" is unfalsifiable | Every check runs against captured evidence: runtime probes, test artifacts, repo configs, and the git diff |
| Agents quietly rewrite the rules they're judged by | Protected paths are hash-locked; edits require a proposal and a human decision |

---

## Architecture

```
  intents/**/*.md
  INV-001  INV-002  INV-003  JRN-001
  kind: invariant | journey
  YAML frontmatter + Markdown prose
            |
            v
  +-----------------------------------------------------------------+
  |                      intentguard verify                         |
  |                                                                 |
  |    Policy Engines                 Evidence Bundle               |
  |    +-------------+                +--------------------------+  |
  |    | cel         |<---------------| runtime  probes + globs  |  |
  |    | rego        |                | tests    globs           |  |
  |    | agent       |                | repo     configs + diff  |  |
  |    +-------------+                +--------------------------+  |
  +---------------------|-------------------------------------------+
                        |
            pass -------+-------- fail / escalate
                        |
        +---------------+----------------+
        |                                |
        v                                v
  intent.lock.json               Human Escalation
  sha256 of protected paths      propose -> proposals/<id>.{json,md}
  (excludes itself)              approve | reject -> audit.jsonl
        |                                |
        +---------------+----------------+
                        |
                        v
        Antigravity PreToolUse hook   +   git pre-commit
                  mode: deny | force_ask
```

**Reading order:** intent docs are the source of truth → engines evaluate them against evidence → results are reported and, on failure, either block (hook) or escalate (proposal) → the lockfile guarantees the intent, policies, hook config, and rules themselves were not edited to make a check pass.

---

## Repository Layout

```
cmd/intentguard/          CLI entrypoint
internal/config/          intentguard.yaml loading + defaults
internal/intent/          intent doc parsing (invariant / journey)
internal/evidence/        evidence bundle capture + normalization
internal/check/           check orchestration (check.go)
internal/check/cel/       CEL engine
internal/check/rego/      Rego (OPA v1) engine
internal/check/agent/     Independent Agent Reviewer
internal/lock/            SHA-256 tamper lock
internal/escalate/        proposals, approvals, audit log
internal/hook/            Antigravity PreToolUse hook
internal/report/          text / json / markdown output
demo/ledger-service/      self-contained demo system (ledger, intents, policies, config, lockfile)
```

**Module:** `github.com/rserva/intentguard` · **Go:** 1.27+
**Dependencies:** `cel.dev/cel-go/cel`, `github.com/open-policy-agent/opa/v1/rego`, `gopkg.in/yaml.v3`

---

## Quickstart

```bash
# Install the latest release (binary lands in $GOBIN / $GOPATH/bin)
go install github.com/rserva/intentguard/cmd/intentguard@latest

# Or build from a checkout
go build -o bin/intentguard ./cmd/intentguard
```

```bash
# 1. See what intents are loaded and which engines back them
intentguard --repo demo/ledger-service list

# 2. Run probes, capture evidence, evaluate every check
intentguard --repo demo/ledger-service verify --probes

# 3. Prove the intent + policy files themselves are untouched
intentguard --repo demo/ledger-service check-lock

# 4. Re-baseline the lock after a reviewed change
intentguard --repo demo/ledger-service lock --approver "@rserva" --reason "INV-002 policy update approved"
```

`demo/ledger-service/` is a self-contained example project, so you can equally `cd demo/ledger-service` and run `intentguard` directly inside it — its own `intentguard.yaml` is discovered from the working directory and `--repo` is unnecessary.

`verify --probes` executes the configured evidence probes, snapshots runtime state, collects test artifacts, reads repo configs, and captures the working diff — then feeds all of it to the engines.

---

## Configuration

`intentguard.yaml` at the repo root. Every field below is optional; the defaults shown are what ships.

```yaml
version: 1

intents_dir: intents
lockfile: intent.lock.json
proposals_dir: .intentguard/proposals
audit_log: .intentguard/audit.jsonl

protected_paths:
  - "intents/**"
  - "policies/**"
  - "intentguard.yaml"
  - "intent.lock.json"
  - ".agents/hooks.json"
  - ".agents/rules/intentguard.md"

hook:
  mode: deny            # deny | force_ask

evidence:
  # Example probe + glob configuration — replace the command and patterns with your own.
  probes:
    - name: ledger-health
      command: "go run ./cmd/ledger-service probe"
      dir: demo/ledger-service
      output_path: demo/ledger-service/artifacts/probe.json
  runtime_globs:
    - "demo/**/artifacts/*.json"
  test_globs:
    - "demo/**/artifacts/tests/*.json"
  repo_config_globs:
    - "demo/**/config/*.yaml"

agent_reviewer:
  backend: mock         # mock | openai-compat | command
  endpoint: ""
  model: ""
  api_key_env: OPENAI_API_KEY
  command: ""
  timeout_seconds: 30
```

### Evidence Bundle

Every check sees the same normalized structure:

| Section | Contents |
| --- | --- |
| `runtime` | Probe outputs and runtime glob captures |
| `tests` | Test result artifacts matched by `test_globs` |
| `repo.files` | Files in scope |
| `repo.configs` | Parsed repo config files |
| `repo.diff` | `changed_files`, `staged_files`, `unstaged_files`, `patch` |

Values are normalized through a JSON round-trip with `UseNumber()`: whole numbers become `int64`, fractional numbers become `float64`, and `map[any]any` becomes `map[string]any`. CEL and Rego therefore see identical types regardless of where a value originated.

---

## Intent Documents

Each intent is a Markdown file under `intents/**/*.md`: a YAML frontmatter block delimited by `---` carries the machine-readable metadata and checks, and the Markdown body carries the human-readable prose.

```markdown
---
kind: invariant
id: INV-001
title: Ledger postings always balance
status: active
severity: error
owners: ["@ledger-team"]
scope:
  - "demo/ledger-service/**"
invariants:
  - "For every journal entry, sum(debits) == sum(credits)."
checks:
  - id: INV-001-cel
    engine: cel
    expr: "evidence.runtime.entries.all(e, e.debits.sum() == e.credits.sum())"
    description: "All journal entries balance."
---

# Ledger postings always balance

For every journal entry, the sum of debits must equal the sum of credits.

This invariant is evaluated against every entry captured in the evidence bundle; the
`checks` block above is what the CEL engine runs.
```

Journeys add ordered steps, each with an actor, an action, and an expectation:

```markdown
---
kind: journey
id: JRN-001
title: A deposit settles to the available balance
steps:
  - id: s1
    actor: customer
    action: submit deposit
    expects: "deposit is recorded as pending"
  - id: s2
    actor: ledger
    action: settle deposit
    expects: "available_balance increases by the deposit amount"
---

# A deposit settles to the available balance

A customer submits a deposit. The ledger records it as pending, then settles it so the
available balance increases by the deposit amount.

Steps are ordered; each one names an actor, an action, and what must be true afterwards.
```

**Fields (YAML frontmatter):** `kind` (`invariant` | `journey`), `id`, `title`, `status` (`active` | `draft` | `deprecated`), `severity` (`error` | `warn`, default `error`), `owners`, `scope`, `invariants`, `steps`, `checks`. The Markdown body is free-form prose that the Independent Agent Reviewer reads alongside the evidence bundle.

---

## Check Engines

| Engine | Use it for | Check fields |
| --- | --- | --- |
| `cel` | Deterministic assertions over the evidence bundle | `expr` |
| `rego` | Structural and policy queries over repo state and diffs | `policy` (`.rego` file), `query` |
| `agent` | Judgment calls no expression can encode — naming, safety, "does this diff respect the intent?" | `rubric`, `mock_expect` |

The **Independent Agent Reviewer** is deliberately independent: it receives the intent prose plus the evidence bundle and returns a verdict against a written rubric. Backends:

- `mock` — deterministic, offline, driven by `mock_expect`. Safe for CI and demos.
- `openai-compat` — any OpenAI-compatible `/chat/completions` endpoint; key read from `api_key_env`.
- `command` — shell out to your own reviewer; JSON on stdout.

All backends honor `timeout_seconds` (default `30`). Skip agent checks entirely with `verify --skip-agent`, or override the backend with `--agent-backend`.

### Results

Each check produces a `CheckResult` with status `pass`, `fail`, `escalate`, `skipped`, or `error`, plus violations carrying `file`, `line`, `claim`, and the `evidence` that contradicted it. A violation with `requires_intent_change: true` is the signal to escalate rather than patch.

---

## Tamper Protection

`intentguard lock` records the SHA-256, kind, and size of every protected path. `intent.lock.json` deliberately excludes itself from its own manifest.

```bash
intentguard check-lock   # exit 2 on tamper or mismatch
```

`verify` runs the lock check first. If protected material drifted, verification stops immediately with **exit 2** — a failing check on a tampered intent is not a trustworthy result.

---

## Human Escalation Workflow

When a check fails because the *intent* is wrong — not the code — the correct move is a proposal, not an edit.

```bash
# 1. Propose a change to a protected file
intentguard propose \
  --intent INV-002 \
  --target policies/inv-002-idempotency.rego \
  --rationale "Settlement window moved from 24h to 12h per product decision" \
  --proposed-file ./inv-002-idempotency.rego.new \
  --by "alice"

# 2. Review what's open
intentguard proposals
intentguard proposals show PROP-20260101-120000-a1b2

# 3. Decide
intentguard approve PROP-20260101-120000-a1b2 --approver "@rserva" --note "Matches product spec v3"
intentguard reject  PROP-20260101-120001-c3d4 --reviewer "@rserva" --reason "Breaks INV-001 balance guarantee"
```

Proposal ids look like `PROP-20260101-120000-a1b2` — `PROP-<UTC date>-<UTC time>-<random suffix>`. Each proposal is written as `<proposals_dir>/<id>.json` (machine-readable, includes `base_sha256`, `proposed_content`, and a `diff_preview`) and `<proposals_dir>/<id>.md` (human-readable review copy). Every `propose`, `approve`, and `reject` appends a JSON line to `audit_log`.

Approvals are bound to the base hash: if the target file changed after the proposal was written, the approval is stale and will not silently apply.

`intentguard approve` finishes the job for you: it writes the proposed content to the target file, records the approval on the proposal, and re-seals `intent.lock.json` with the new hashes — there is no separate re-baseline step. `intentguard lock --approver <name> --reason <msg>` is only needed when a human edits protected material by hand, outside the proposal flow, and wants to re-baseline the lockfile.

---

## Antigravity Integration

Three files make IntentGuard active inside the agent loop. All three are protected paths.

### `.agents/hooks.json`

Registers the `PreToolUse` hook that runs `intentguard hook pre-tool-use`. The hook reads Antigravity's camelCase tool-call JSON from stdin and writes a decision JSON to stdout.

> **`intentguard` must be on `PATH`.** The hook invokes the bare command name, so install it with `go install github.com/rserva/intentguard/cmd/intentguard@latest` (or copy a built `intentguard` into a directory on `PATH`) before enabling the hook.

| `hook.mode` | Behavior |
| --- | --- |
| `deny` | Writes targeting protected paths are blocked outright |
| `force_ask` | The write proceeds only after an explicit human confirmation |

### `.agents/rules/intentguard.md`

An always-on rule that tells the agent the ground rules: intents are read-only, failing checks must be escalated via `propose` rather than edited around, and `verify` must pass before a change is considered done.

### `.agents/skills/intent-review/SKILL.md`

A skill that walks the agent through a review: read the intent, capture evidence, run the check, and — if the intent itself is wrong — draft a proposal with a rationale and diff preview instead of editing the protected file.

### Git `pre-commit`

```bash
intentguard install-hooks
```

Writes `.git/hooks/pre-commit`, which runs `check-lock` and `verify` before any commit lands. A tampered lock or a failing check blocks the commit.

---

## Demo System

`demo/ledger-service/` is a small, runnable ledger that exercises every engine end to end. It is a self-contained IntentGuard example project: it carries its own `intentguard.yaml`, `intent.lock.json`, `intents/`, and `policies/`, so it can be verified independently of the repository root.

| Intent | Engine | What it proves |
| --- | --- | --- |
| **INV-001** | `cel` | Every transaction has at least two non-zero entries that sum to zero, and no non-system account holds a negative balance (`demo/ledger-service/policies/inv-001-balance.cel`) |
| **INV-002** | `rego` | OpenAPI `/transfers` and `/refunds` declare a required `Idempotency-Key` header, and runtime traces prove replayed keys return the original `tx_id` without duplicate writes (`demo/ledger-service/policies/inv-002-idempotency.rego`) |
| **INV-003** | `agent` | The Independent Agent Reviewer verifies error propagation and non-bypassable mutation guards in `demo/ledger-service/ledger.go` |
| **JRN-001** | `rego` + `cel` | End-to-end peer transfer, idempotent retry, and refund journey passes all 6 steps and reconciles final balances (`demo/ledger-service/policies/jrn-001-peer-transfer.rego` + inline CEL) |

Run it:

```bash
intentguard --repo demo/ledger-service verify --probes --format markdown

# or, from inside the example project
cd demo/ledger-service && intentguard check-lock
```

Probe and journey artifacts land in `demo/ledger-service/artifacts/` and are picked up by the `runtime_globs` / `test_globs` patterns declared in `demo/ledger-service/intentguard.yaml`.

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `list [--repo <dir>]` | List loaded intents, engines, and statuses |
| `check-lock [--repo <dir>]` | Verify protected paths against `intent.lock.json` |
| `lock [--repo <dir>] --approver <name> --reason <msg>` | Re-baseline the lockfile |
| `verify [--repo <dir>] [--probes] [--skip-agent] [--agent-backend <b>] [--format text\|json\|markdown] [--skip-lock]` | Capture evidence and run all checks |
| `propose --intent <id> --target <path> --rationale <msg> [--proposed-file <f> \| --proposed-content <s>] [--by <name>]` | Open a change proposal |
| `proposals [list\|show <id>]` | List or inspect proposals |
| `approve <id> --approver <name> [--note <msg>]` | Approve a proposal — writes the target file and re-seals the lock |
| `reject <id> --reviewer <name> --reason <msg>` | Reject a proposal |
| `hook pre-tool-use` | Antigravity `PreToolUse` hook (stdin JSON → stdout decision) |
| `install-hooks` | Write `.git/hooks/pre-commit` |

`--repo <dir>` points IntentGuard at a different repository root (default: the current working directory). `--skip-lock` runs the checks without the leading tamper-lock verification.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All checks passed |
| `1` | One or more checks failed |
| `2` | Lock mismatch or tamper detected |

---

## Path Normalization

Intent docs, proposals, evidence bundles, and glob matching all use **forward slashes** (`filepath.ToSlash`), with `./` stripped and paths run through `filepath.Clean`. On Windows (`runtime.GOOS == "windows"`), path comparisons and glob matching are **case-insensitive**, so `Intents/INV-001.md` and `intents/inv-001.md` resolve to the same protected file.

Globstar is supported throughout: `intents/**`, `policies/**`, `*.json`, and `demo/**/artifacts/*.json` all match as expected.

---

## Development

```bash
go build ./...
go test ./...
go vet ./...
```

Adding a new engine means implementing the check contract under `internal/check/` and registering it in `internal/check/`. Adding a new evidence source means extending `internal/evidence/` and surfacing it through `EvidenceBundle.ToMap()` so every engine sees it.

---

## Contributing

Contributions are welcome — new engines, evidence sources, demo intents, and documentation all help.

1. Fork the repo and create a branch from `main`.
2. Keep changes focused; one engine, one fix, or one doc per pull request.
3. Add or update tests: `go test ./...` must pass, and `go vet ./...` must be clean.
4. If you change protected material (`intents/`, `policies/`, `intentguard.yaml`, `.agents/**`), re-baseline the lock with `intentguard lock --approver <you> --reason "<why>"` and include the updated `intent.lock.json` in the same commit.
5. Open a pull request describing the intent change, the evidence it is checked against, and how you verified it.

Please read [CONTRIBUTING.md](CONTRIBUTING.md) for the full development workflow, commit conventions, and review expectations.

---

## Security

IntentGuard reads repository diffs, runs configured probe commands, and can shell out to an external reviewer backend — treat its configuration as trusted input.

- Never point `evidence.probes[].command` or `agent_reviewer.command` at unreviewed sources.
- Keep API keys out of `intentguard.yaml`; reference them by environment variable via `api_key_env`.
- Review every proposal diff before approving, and keep `audit.jsonl` under version control or in an append-only store.
- Do not commit `.intentguard/` proposal artifacts that contain secrets from captured evidence.

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md) for the disclosure process and supported versions.

---

## License

IntentGuard is released under the **Apache License 2.0**. See [LICENSE](LICENSE) for the full text.

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. Contributions submitted for inclusion are licensed under the same terms — see [CONTRIBUTING.md](CONTRIBUTING.md).