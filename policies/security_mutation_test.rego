package regoshield.mutation_test

import data.regoshield.mutation
import data.regoshield.validation

fixable := {"RS001", "RS002", "RS003", "RS004", "RS005", "RS006", "RS007", "RS011"}

bad := {
	"kind": "Pod",
	"spec": {
		"hostNetwork": true,
		"securityContext": {"runAsUser": 0, "fsGroup": 2000},
		"containers": [{"name": "app", "image": "nginx", "securityContext": {
			"privileged": true,
			"runAsUser": 0,
			"runAsNonRoot": false,
			"seccompProfile": {"type": "Unconfined"},
			"capabilities": {"add": ["SYS_ADMIN", "NET_BIND_SERVICE"]},
		}}],
	},
}

test_patch_fixes_every_fixable_rule if {
	patches := mutation.patches with input as bad
	fixed := json.patch(bad, [p | some p in patches])
	found := validation.violations with input as bad
	remaining := validation.violations with input as fixed
	before := {v.id | some v in found}
	left := {v.id | some v in remaining}
	before & fixable == fixable
	left == {"RS009", "RS010"}
}

test_patch_keeps_unrelated_settings if {
	patches := mutation.patches with input as bad
	fixed := json.patch(bad, [p | some p in patches])
	fixed.spec.securityContext.fsGroup == 2000
	fixed.spec.containers[0].securityContext.capabilities == {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]}
}

test_patch_is_idempotent if {
	patches := mutation.patches with input as bad
	fixed := json.patch(bad, [p | some p in patches])
	again := mutation.patches with input as fixed
	count(again) == 0
}

test_non_workloads_are_untouched if {
	patches := mutation.patches with input as {"kind": "Service", "spec": {"hostNetwork": true}}
	count(patches) == 0
}

test_empty_seccomp_profile_is_fixed if {
	doc := {"kind": "Pod", "spec": {"containers": [{"name": "app", "securityContext": {"seccompProfile": {}}}]}}
	patches := mutation.patches with input as doc
	fixed := json.patch(doc, [p | some p in patches])
	fixed.spec.containers[0].securityContext.seccompProfile == {"type": "RuntimeDefault"}
}
