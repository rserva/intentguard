package intentguard.inv002

import rego.v1

# ---------------------------------------------------------------------------
# INV-002 - Idempotency
#
# 1. Contract: every mutating ledger operation in the OpenAPI spec must declare
#    a REQUIRED `Idempotency-Key` header parameter.
# 2. Runtime: the journey trace must show that a replayed idempotency key
#    returns the ORIGINAL transaction (duplicate_of == tx_id) and that no key
#    was executed twice without a replay marker.
# ---------------------------------------------------------------------------

openapi_path := "demo/ledger-service/openapi.yaml"

idempotency_ops := {"/transfers", "/refunds"}

# --- defensive accessors ---------------------------------------------------

obj(v) := out if {
	is_object(v)
	out := v
}

obj(v) := {} if {
	not is_object(v)
}

arr(v) := out if {
	is_array(v)
	out := v
}

arr(v) := [] if {
	not is_array(v)
}

non_empty_string(s) if {
	type_name(s) == "string"
	trim_space(s) != ""
}

# --- evidence wiring -------------------------------------------------------

evidence := obj(object.get(input, "evidence", {}))

repo := obj(object.get(evidence, "repo", {}))

configs := obj(object.get(repo, "configs", {}))

openapi := obj(object.get(configs, openapi_path, {}))

paths := obj(object.get(openapi, "paths", {}))

runtime := obj(object.get(evidence, "runtime", {}))

traces := obj(object.get(runtime, "journey_traces", {}))

transfers_raw := object.get(traces, "transfers", null)

transfers := arr(transfers_raw)

# --- contract helpers ------------------------------------------------------

post_operation(op) := obj(object.get(obj(object.get(paths, op, {})), "post", {}))

is_idempotency_header(p) if {
	is_object(p)
	p["in"] == "header"
	p["name"] == "Idempotency-Key"
}

declares_required_idempotency_key(op) if {
	some p in arr(object.get(post_operation(op), "parameters", []))
	is_idempotency_header(p)
	p["required"] == true
}

# --- 1. OpenAPI contract checks -------------------------------------------

deny contains sprintf(
	"INV-002: OpenAPI contract %q is missing from evidence.repo.configs; idempotency cannot be verified",
	[openapi_path],
) if {
	count(openapi) == 0
}

deny contains sprintf(
	"INV-002: OpenAPI contract %q declares no `paths` object; idempotency headers cannot be verified",
	[openapi_path],
) if {
	count(openapi) > 0
	count(paths) == 0
}

deny contains sprintf(
	"INV-002: OpenAPI contract %q is missing the `post` operation for %q; mutating endpoints must be contractually idempotent",
	[openapi_path, op],
) if {
	count(openapi) > 0
	some op in idempotency_ops
	count(post_operation(op)) == 0
}

deny contains sprintf(
	"INV-002: OpenAPI contract %q does not declare a required `Idempotency-Key` header parameter on `post %q`",
	[openapi_path, op],
) if {
	count(openapi) > 0
	some op in idempotency_ops
	count(post_operation(op)) > 0
	not declares_required_idempotency_key(op)
}

# --- 2. Runtime journey trace checks ---------------------------------------

deny contains "INV-002: runtime journey_traces evidence is missing; idempotent replay behaviour cannot be verified" if {
	count(traces) == 0
}

deny contains "INV-002: journey trace evidence has no `transfers` array; idempotent replay behaviour cannot be verified" if {
	count(traces) > 0
	transfers_raw == null
}

deny contains "INV-002: journey trace evidence `transfers` field is not an array; idempotent replay behaviour cannot be verified" if {
	count(traces) > 0
	not (transfers_raw == null)
	not is_array(transfers_raw)
}

deny contains sprintf("INV-002: transfer at index %v has no non-empty `idempotency_key`", [i]) if {
	count(traces) > 0
	is_array(transfers)
	some i, t in transfers
	is_object(t)
	not non_empty_string(object.get(t, "idempotency_key", null))
}

retried_transfers := [t |
	some t in transfers
	is_object(t)
	t["retried"] == true
]

deny contains "INV-002: journey trace contains no retried transfer (`retried == true`); idempotent replay was never exercised" if {
	count(traces) > 0
	is_array(transfers)
	count(retried_transfers) == 0
}

deny contains sprintf(
	"INV-002: retried transfer %v does not report `duplicate_of` equal to its own `tx_id`; the replay minted a duplicate transaction instead of returning the original",
	[object.get(t, "tx_id", "<unknown>")],
) if {
	count(traces) > 0
	is_array(transfers)
	some t in retried_transfers
	not (t["duplicate_of"] == t["tx_id"])
}

executed_transfers := [t |
	some t in transfers
	is_object(t)
	object.get(t, "retried", false) != true
]

executed_keys := [k |
	some t in executed_transfers
	non_empty_string(object.get(t, "idempotency_key", null))
	k := t["idempotency_key"]
]

key_occurrences(k) := count([x | some x in executed_keys; x == k])

deny contains sprintf(
	"INV-002: idempotency_key %q was executed %v times without a replay marker; duplicate execution detected",
	[k, key_occurrences(k)],
) if {
	count(traces) > 0
	is_array(transfers)
	some k in executed_keys
	key_occurrences(k) > 1
}