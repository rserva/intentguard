package intentguard.jrn001

import rego.v1

expected_step_ids := {
	"step-1-create-accounts",
	"step-2-deposit",
	"step-3-transfer",
	"step-4-retry-transfer",
	"step-5-refund",
	"step-6-assert-final-state",
}

expected_final_balances := {
	"alice": 1000,
	"bob": 0,
	"system:treasury": -1000,
}

traces := input.evidence.runtime.journey_traces

step_ids := {s.step_id | some s in traces.steps}

deny contains msg if {
	not traces
	msg := "JRN-001: missing journey trace evidence at input.evidence.runtime.journey_traces"
}

deny contains msg if {
	traces
	traces.passed != true
	msg := sprintf("JRN-001: journey_traces.passed must be true, got %v", [traces.passed])
}

deny contains msg if {
	traces
	not is_array(traces.steps)
	msg := "JRN-001: journey_traces.steps must be an array of steps"
}

deny contains msg if {
	traces
	count(traces.steps) == 0
	msg := "JRN-001: journey_traces.steps must not be empty"
}

deny contains msg if {
	some step in traces.steps
	not step.status == "pass"
	msg := sprintf("JRN-001: journey step %v did not pass (status=%v)", [step.step_id, step.status])
}

deny contains msg if {
	some sid in expected_step_ids
	not sid in step_ids
	msg := sprintf("JRN-001: required journey step %v is missing from journey_traces.steps", [sid])
}

deny contains msg if {
	not traces.final_balances
	msg := "JRN-001: missing journey_traces.final_balances"
}

deny contains msg if {
	some account, expected in expected_final_balances
	bal := object.get(traces.final_balances, account, null)
	not bal == expected
	msg := sprintf("JRN-001: final balance mismatch for %v: expected %v, got %v", [account, expected, bal])
}

deny contains msg if {
	some step in traces.steps
	step.step_id == "step-6-assert-final-state"
	is_object(step.details)
	is_object(step.details.final_balances)
	some account, expected in expected_final_balances
	not step.details.final_balances[account] == expected
	msg := sprintf("JRN-001: step-6-assert-final-state reports %v=%v but expected %v", [account, step.details.final_balances[account], expected])
}

deny contains msg if {
	some step in traces.steps
	step.step_id == "step-3-transfer"
	not step.details.from == "alice"
	msg := sprintf("JRN-001: step-3-transfer must debit alice, got from=%v", [step.details.from])
}

deny contains msg if {
	some step in traces.steps
	step.step_id == "step-3-transfer"
	not step.details.to == "bob"
	msg := sprintf("JRN-001: step-3-transfer must credit bob, got to=%v", [step.details.to])
}

deny contains msg if {
	some step in traces.steps
	step.step_id == "step-4-retry-transfer"
	not step.details.replayed == true
	msg := "JRN-001: step-4-retry-transfer must report a replayed (idempotent) retry"
}

deny contains msg if {
	not is_array(traces.transfers)
	msg := "JRN-001: journey_traces.transfers must be an array of transfers"
}

deny contains msg if {
	count([t | some t in traces.transfers; object.get(t, "retried", false) != true]) != 1
	msg := sprintf("JRN-001: exactly one non-retried transfer must be recorded in journey_traces.transfers, got %v", [count([t | some t in traces.transfers; object.get(t, "retried", false) != true])])
}

deny contains msg if {
	some step in traces.steps
	step.step_id == "step-4-retry-transfer"
	some original in traces.steps
	original.step_id == "step-3-transfer"
	not step.details.tx_id == original.details.tx_id
	msg := sprintf("JRN-001: retried transfer must resolve to the original step-3-transfer tx_id %v, got %v", [original.details.tx_id, step.details.tx_id])
}