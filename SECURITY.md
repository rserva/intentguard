# Security Policy

**IntentGuard** — intent-as-code verification for agent-driven repositories.
Module: `github.com/rserva/intentguard`

---

## 1. Reporting a Vulnerability

**Please do not open a public GitHub issue for security problems.**

Report vulnerabilities privately through GitHub Security Advisories:

> **https://github.com/rserva/intentguard/security/advisories/new**

### What to include

To help us triage quickly, please provide:

- **Affected surface** — CLI subcommand (`check-lock`, `verify`, `lock`, `propose`, `approve`, `reject`, `hook pre-tool-use`, `install-hooks`), package (`internal/check/cel`, `internal/check/rego`, `internal/check/agent`, `internal/lock`, `internal/evidence`, `internal/hook`, `internal/escalate`), or configuration key.
- **Version / commit SHA** and `go version` output.
- **Operating system and shell.** IntentGuard has platform-specific path handling (`runtime.GOOS == "windows"` uses case-insensitive comparison and glob matching). Please state whether the issue is Windows-specific, POSIX-specific, or cross-platform.
- **Minimal reproduction** — a small repository or a trimmed `intentguard.yaml` plus the relevant `intents/*.yaml` documents.
- **Impact assessment** — what an attacker gains: bypassing a protected-path check, forging a `pass` result, writing outside the intended target path, executing an unintended command, or leaking a secret.
- **Whether the issue is exploitable by a *cooperating* agent or requires an *adversarial* agent** (see [§3](#3-threat-model)).

### Triage and disclosure

| Stage | Target |
| --- | --- |
| Initial acknowledgement | 3 business days |
| Severity triage & affected-version confirmation | 7 business days |
| Fix or mitigation released | 30 days for High/Critical, best-effort otherwise |
| Public disclosure | Coordinated with the reporter, after release |

We will credit reporters in the advisory unless they prefer to remain anonymous.

### Out of scope for this policy

- Findings that require the attacker to already have write access to the default branch, to `intent.lock.json`, or to CI secrets. At that point the attacker can rewrite the intent baseline directly; IntentGuard cannot help.
- Vulnerabilities in third-party dependencies (`cel.dev/cel-go/cel`, `github.com/open-policy-agent/opa/v1/rego`, `gopkg.in/yaml.v3`). Report those upstream, but do let us know if we ship a vulnerable version.

---

## 2. Supported Versions

| Version | Supported |
| --- | --- |
| Latest tagged release | ✅ |
| `main` | ⚠️ Best effort |
| Older tags | ❌ |

IntentGuard requires **Go 1.24+**. Older toolchains are not supported and may not receive security backports.

---

## 3. Threat Model

IntentGuard exists to make **silent drift between an agent's stated intent and its actual behavior** visible, reviewable, and attributable. It is a *governance and audit* tool, not a containment tool.

### 3.1 What IntentGuard protects

- **Intent documents** (`intents/**`) — invariants and journeys that define what the system is supposed to do.
- **Policy documents** (`policies/**`) — CEL and Rego expressions evaluated against evidence.
- **The configuration and lockfile** — `intentguard.yaml`, `intent.lock.json`.
- **Agent integration points** — `.agents/hooks.json`, `.agents/rules/intentguard.md`.
- **The audit trail** — `.intentguard/audit.jsonl` and `.intentguard/proposals/*.json|*.md`.

### 3.2 Trust boundaries

```
┌──────────────────────────────────────────────────────────────────┐
│  UNTRUSTED                                                       │
│  • Agent-generated code, prompts, tool calls                     │
│  • Pull request contents from forks                              │
│  • Runtime output captured by evidence probes                    │
└───────────────────────────┬──────────────────────────────────────┘
                            │  advisory only
                            ▼
┌──────────────────────────────────────────────────────────────────┐
│  ADVISORY LAYER  (cooperating agents)                            │
│  • .agents/hooks.json  →  PreToolUse hook                        │
│  • .agents/rules/intentguard.md  →  workspace rules              │
│  • intentguard hook pre-tool-use  →  deny / force_ask decision   │
└───────────────────────────┬──────────────────────────────────────┘
                            │  verified, not trusted
                            ▼
┌──────────────────────────────────────────────────────────────────┐
│  ENFORCEMENT LAYER  (Git & CI — the real boundary)               │
│  • intentguard check-lock   (SHA-256, exit 2 on tamper)          │
│  • intentguard verify       (CEL/RegO/agent checks, exit 1/2)    │
│  • .git/hooks/pre-commit    (install-hooks)                      │
│  • GitHub branch protection + .github/CODEOWNERS                 │
└──────────────────────────────────────────────────────────────────┘
```

### 3.3 Adversary assumptions

| Adversary | IntentGuard's position |
| --- | --- |
| **Cooperating agent** that follows workspace rules and honors hooks | ✅ Well served. Hooks and rules catch accidental drift early. |
| **Confused agent** that ignores `.agents/rules/intentguard.md` | ⚠️ Partially served. `verify` and `check-lock` still fail the build. |
| **Adversarial agent with unrestricted shell access** | ❌ **Not contained.** See [§4.1](#41-agent-hooks-are-defense-in-depth-not-a-sandbox). |
| **Malicious contributor via pull request** | ✅ Served, *if* branch protection and CODEOWNERS are configured. |
| **Attacker with write access to the default branch** | ❌ Out of scope. They can re-baseline the lockfile. |

---

## 4. Enforcement Boundaries

### 4.1 Agent hooks are defense-in-depth, **not a sandbox**

The `PreToolUse` hook registered in `.agents/hooks.json` invokes:

```
intentguard hook pre-tool-use
```

It reads a camelCase JSON payload on stdin and writes a decision JSON on stdout. With `hook.mode: deny` it can refuse a tool call that touches a protected path; with `hook.mode: force_ask` it can require a human confirmation.

**This is a cooperative protocol, not an access control mechanism.**

An agent with unrestricted shell access can:

- Invoke the underlying tool directly, bypassing the hook wrapper entirely.
- Edit `.agents/hooks.json` to remove or weaken the hook — the hook file is *itself* a protected path, but protection is enforced *by the hook*, which is circular.
- Set environment variables, change the working directory, or run in a container where the hook is never loaded.
- Simply not read `.agents/rules/intentguard.md`.

> **Treat hook denials as a strong signal, never as a guarantee.** Any security property that must hold must also be enforced at the Git and CI boundary described below.

### 4.2 Hard enforcement lives at the Git & CI boundary

The following controls **do** hold against an adversarial agent, because they are enforced by infrastructure the agent does not control:

#### a) Lockfile integrity — `intentguard check-lock`

`intent.lock.json` records a SHA-256 digest, kind, and size for every protected file:

```json
{
  "version": 1,
  "updated_at": "2025-01-01T00:00:00Z",
  "updated_by": "alice",
  "reason": "initial baseline",
  "files": {
    "intents/checkout-invariant.yaml": { "sha256": "…", "kind": "intent", "size": 812 },
    "policies/checkout.rego":          { "sha256": "…", "kind": "policy", "size": 431 }
  }
}
```

`intentguard check-lock` recomputes every digest and **exits with code 2** on any mismatch, addition, or removal. Run it in CI on every pull request.

> **Important limitation:** `intent.lock.json` deliberately excludes *itself* from its `Files` map. The lockfile therefore has no self-integrity digest. An attacker who can rewrite the lockfile can re-baseline it to match tampered intents. **This is why branch protection and CODEOWNERS are mandatory, not optional** — the lockfile's security derives entirely from the fact that changes to it require review.

#### b) Verification — `intentguard verify`

```
intentguard verify [--probes] [--skip-agent] \
                   [--agent-backend mock|openai-compat|command] \
                   [--format text|json|markdown]
```

Exit codes are the CI contract:

| Exit code | Meaning |
| --- | --- |
| `0` | All checks passed |
| `1` | One or more checks failed (`fail`) |
| `2` | Lockfile mismatch or tamper detected |

Treat exit code `2` as a **security incident**, not a test failure. Investigate before re-baselining.

#### c) Git pre-commit hooks — `intentguard install-hooks`

`intentguard install-hooks` writes `.git/hooks/pre-commit`. This is a **local convenience**, not a security control: `.git/hooks/` is not cloned, is trivially bypassed with `git commit --no-verify`, and is under the committer's control. It exists to catch drift before it is pushed. **Never rely on it as your only gate.**

#### d) GitHub branch protection + CODEOWNERS

This is the control that actually makes the lockfile meaningful. Recommended configuration:

```
# .github/CODEOWNERS
/intents/**              @org/intent-owners
/policies/**             @org/policy-reviewers
/intentguard.yaml        @org/security
/intent.lock.json        @org/security @org/intent-owners
/.agents/hooks.json      @org/security
/.agents/rules/**        @org/security
```

Branch protection requirements for the default branch:

- [ ] Require a pull request before merging; **no direct pushes**.
- [ ] Require **review from CODEOWNERS** on every changed protected path.
- [ ] Require the `intentguard verify` and `intentguard check-lock` status checks to pass.
- [ ] Require branches to be up to date before merging.
- [ ] **Disable bypass for admins** on the intent and lockfile paths.
- [ ] Restrict who can dismiss reviews or force-push.

### 4.3 The proposal workflow is the sanctioned change path

Protected paths should never be edited directly by an agent. Changes flow through:

```
intentguard propose --intent <id> --target <path> --rationale <msg> \
                    [--proposed-file <file> | --proposed-content <str>] [--by <name>]
intentguard proposals list
intentguard proposals show <id>
intentguard approve <id> --approver <name> [--note <msg>]
intentguard reject  <id> --reviewer <name> --reason <msg>
```

Each proposal is persisted as `.intentguard/proposals/<id>.json` and `<id>.md`, and every event is appended to `.intentguard/audit.jsonl` as a JSON line. Approvals record `BaseSHA256`, `ReviewedBy`, `ReviewedAt`, and `ReviewNote`, so a proposal cannot be silently applied on top of a file that has since changed.

**Security requirements for this workflow:**

- `approve` must be performed by a human with CODEOWNERS authority on the target path — not by the proposing agent.
- Reviewers must read `DiffPreview` and `ProposedContent` in full. An agent-authored proposal is untrusted input.
- `--target` must resolve to a path already covered by `protected_paths`. A target outside that set is a red flag and should be rejected.
- Re-baselining the lockfile (`intentguard lock --approver <name> --reason <msg>`) must be a deliberate, reviewed act with a meaningful `--reason`.

---

## 5. Secrets and Credential Handling

### 5.1 Never commit API keys

The agent reviewer resolves credentials **only** through an environment variable name:

```yaml
agent_reviewer:
  backend: openai-compat
  endpoint: https://api.example.com/v1
  model: gpt-4o-mini
  api_key_env: INTENTGUARD_REVIEWER_KEY   # name only — never the value
  timeout_seconds: 30
```

`api_key_env` stores the **name** of the environment variable. The key itself must come from your CI secret store (GitHub Actions secrets, Vault, etc.) at runtime.

- ❌ Never place a literal key in `intentguard.yaml`, in an intent document, in a proposal, or in a test fixture.
- ❌ Never echo the resolved value into `--format json` or `--format markdown` output, into `.intentguard/audit.jsonl`, or into an evidence bundle.
- ✅ Scope reviewer credentials to the CI job that runs `verify`, and prefer a **read-only, low-privilege** key.
- ✅ Rotate any key that has ever appeared in a commit, a proposal file, or an evidence artifact.

### 5.2 `agent_reviewer.command` is arbitrary code execution

The `command` backend runs a shell command supplied by configuration. **This is remote code execution by design.**

- ❌ **Never accept an `agent_reviewer.command` template from an untrusted pull request.** A fork can propose a command that exfiltrates the evidence bundle, reads CI secrets, or pivots into your network.
- ✅ Treat `intentguard.yaml` as a protected path owned by security (see CODEOWNERS above).
- ✅ Prefer `backend: mock` for CI on untrusted input, and `backend: openai-compat` with a fixed `endpoint` for trusted branches.
- ✅ Pin `endpoint` to an allowlisted host. Do not let a PR change it.
- ✅ Keep `timeout_seconds` bounded (default `30`) so a hung command cannot stall a runner indefinitely.

### 5.3 Evidence probes execute commands

`evidence.probes` entries (`{name, command, dir, output_path}`) are executed when `verify --probes` is used. The same rules apply:

- Probes are configuration, not data. A PR that adds or modifies a probe is proposing code execution.
- Require CODEOWNERS review on any change to `evidence:` in `intentguard.yaml`.
- Write probe output only to paths inside the workspace; `output_path` must not escape the repository root.

### 5.4 Evidence bundles can leak

`EvidenceBundle` captures `runtime`, `tests`, and `repo` data — including a `diff` object with `changed_files`, `staged_files`, `unstaged_files`, and a **`patch`** field.

The `patch` field contains raw source diffs. If a working tree contains a secret, it will end up in the patch, and from there potentially in:

- `--format json` / `--format markdown` output posted to a PR,
- CI artifacts,
- an external `openai-compat` endpoint.

**Mitigations:**

- Run `verify` on a clean checkout in CI, never on a developer working tree with uncommitted secrets.
- Do not send evidence bundles to a third-party `openai-compat` endpoint unless you control it.
- Add `.env`, `*.pem`, `credentials.json`, and similar to your secret-scanning rules and to `evidence.repo.configs_globs` exclusions.
- Restrict retention and access on CI artifacts containing evidence output.

---

## 6. Known Limitations

These are design boundaries, not bugs. Report anything that goes *beyond* them as a vulnerability.

1. **No OS-level isolation.** IntentGuard does not use seccomp, namespaces, sandboxes, or any kernel enforcement. It cannot stop a process from doing something.
2. **The lockfile has no self-digest.** `intent.lock.json` excludes itself from `Files`. Its integrity depends entirely on Git and branch protection.
3. **Glob matching is a hand-rolled matcher.** The globstar helper supports `intents/**`, `policies/**`, `*.json`, and `demo/**/artifacts/*.json`. It is not a full glob engine. Complex or nested patterns may not match what you expect — **anchor your `protected_paths` explicitly and test them.**
4. **Windows path matching is case-insensitive.** On `runtime.GOOS == "windows"`, path comparisons and glob matching lowercase both sides. This is a correctness measure for Windows filesystems, but it means `Intents/Foo.yaml` and `intents/foo.yaml` are treated as the same path. Do not rely on case to distinguish protected from unprotected files.
5. **All paths are normalized to forward slashes.** `filepath.ToSlash`, `filepath.Clean`, and `strings.TrimPrefix(..., "./")` are applied consistently across `intent.lock.json`, `Proposal`, `EvidenceBundle`, and glob matching. Absolute paths, `..` traversal, and symlink escapes are **not** a solved problem — do not accept `--target` values from untrusted input without validating them against `protected_paths`.
6. **`draft` and `deprecated` intents are not enforcement.** Only `status: active` intents drive `verify` results. An agent that flips an intent to `draft` in an unreviewed PR defeats the check — which is exactly why `intents/**` is protected.
7. **`mock` backend is not a security control.** `backend: mock` and `--skip-agent` exist for local development and deterministic CI. A pipeline that only runs the mock backend has no agent review; do not describe it as such.
8. **Audit log is append-only by convention.** `.intentguard/audit.jsonl` is not cryptographically chained. For tamper-evidence, ship it to an external append-only store.

---

## 7. Hardening Checklist

Use this when adopting IntentGuard in a repository that will host agent-driven changes.

**Configuration**

- [ ] `protected_paths` explicitly lists `intents/**`, `policies/**`, `intentguard.yaml`, `intent.lock.json`, `.agents/hooks.json`, `.agents/rules/intentguard.md`.
- [ ] `hook.mode` is `deny` (not `force_ask`) for agents with write access.
- [ ] `agent_reviewer.api_key_env` is set; no literal key anywhere in the repo.
- [ ] `agent_reviewer.backend` is `openai-compat` with a pinned `endpoint`, or `mock` for untrusted branches.
- [ ] `agent_reviewer.timeout_seconds` is bounded.

**Repository**

- [ ] `.github/CODEOWNERS` covers every protected path.
- [ ] Branch protection: no direct pushes, CODEOWNERS review required, admin bypass disabled.
- [ ] Required status checks include `intentguard check-lock` and `intentguard verify`.
- [ ] Secret scanning and push protection enabled.

**CI**

- [ ] `intentguard check-lock` runs on every pull request; exit code `2` is treated as an incident.
- [ ] `intentguard verify` runs on a clean checkout.
- [ ] Evidence artifacts are access-controlled and short-lived.
- [ ] `--probes` is only enabled on trusted branches.

**Process**

- [ ] Agents may only change protected paths via `intentguard propose`.
- [ ] `approve` requires a human CODEOWNER, never the proposing agent.
- [ ] `intentguard lock --reason` requires a substantive reason and a second reviewer.
- [ ] `.intentguard/audit.jsonl` is shipped to an external append-only store.
- [ ] Any suspected lockfile tamper triggers credential rotation and a full re-baseline from a known-good commit.

---

## 8. If You Suspect Tampering

1. **Do not re-baseline.** Running `intentguard lock` overwrites the evidence of the tamper.
2. Run `intentguard check-lock` and capture the full output — it identifies which files diverged.
3. Run `intentguard verify --format json` and preserve the artifact.
4. Compare `intent.lock.json` against the last known-good commit: `git log -p -- intent.lock.json`.
5. Review `.intentguard/audit.jsonl` for unexpected `propose`, `approve`, or `lock` events.
6. Rotate any credential reachable from the compromised runner.
7. Report via [GitHub Security Advisories](https://github.com/rserva/intentguard/security/advisories/new) if the bypass originated in IntentGuard itself.

---

*Thank you for helping keep IntentGuard and the repositories it governs secure.*