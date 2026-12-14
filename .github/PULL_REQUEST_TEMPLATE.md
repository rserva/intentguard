## Summary
<!-- Describe what changed and why. -->

## Verification Checklist
- [ ] `go test ./...` passes
- [ ] `intentguard check-lock` passes
- [ ] `intentguard verify --probes` passes

## Protected Intents / Policies
- [ ] Does this PR modify `intents/**`, `policies/**`, `intentguard.yaml`, `intent.lock.json`, or `.agents/**`?
  - If **yes**, explain why the invariant/journey or policy must change, reference the `intentguard propose` proposal ID, and ensure human CODEOWNERS approval + re-sealed `intent.lock.json`.
