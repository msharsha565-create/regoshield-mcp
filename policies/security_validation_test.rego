package regoshield.validation_test

import data.regoshield.validation

safe_container := {
	"name": "app",
	"image": "nginx:1.29.1",
	"resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},
	"securityContext": {
		"allowPrivilegeEscalation": false,
		"runAsNonRoot": true,
		"capabilities": {"drop": ["ALL"]},
		"seccompProfile": {"type": "RuntimeDefault"},
	},
}

pod(containers) := {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "t"}, "spec": {"containers": containers}}

with_sc(sc) := object.union(safe_container, {"securityContext": sc})

ids(doc) := {v.id | some v in found} if {
	found := validation.violations with input as doc
}

test_safe_pod_allowed if validation.allow with input as pod([safe_container])

test_root_denied if ids(pod([with_sc({"runAsUser": 0})])) == {"RS002"}

test_privileged_denied if ids(pod([with_sc({"privileged": true})])) == {"RS001"}

test_root_and_privileged_denied if {
	ids(pod([with_sc({"privileged": true, "runAsUser": 0})])) == {"RS001", "RS002"}
}

test_multi_container_reports_only_the_bad_one if {
	bad := object.union(with_sc({"privileged": true}), {"name": "bad"})
	vs := validation.violations with input as pod([safe_container, bad])
	{v.container | some v in vs} == {"bad"}
}

test_missing_security_context_denied if {
	ids(pod([object.remove(safe_container, {"securityContext"})])) == {"RS003", "RS004", "RS005", "RS011"}
}

test_null_security_context_denied if {
	doc := pod([object.union(object.remove(safe_container, {"securityContext"}), {"securityContext": null})])
	ids(doc) == {"RS003", "RS004", "RS005", "RS011"}
}

test_pod_level_root_is_inherited if {
	doc := object.union(pod([safe_container]), {"spec": {"securityContext": {"runAsUser": 0}}})
	ids(doc) == {"RS002"}
}

test_container_overrides_pod_level_root if {
	doc := object.union(pod([with_sc({"runAsUser": 1000})]), {"spec": {"securityContext": {"runAsUser": 0}}})
	ids(doc) == set()
}

test_container_can_undo_pod_level_nonroot if {
	doc := object.union(pod([with_sc({"runAsNonRoot": false})]), {"spec": {"securityContext": {"runAsNonRoot": true}}})
	ids(doc) == {"RS003"}
}

test_init_containers_checked if {
	doc := object.union(pod([safe_container]), {"spec": {"initContainers": [with_sc({"privileged": true})]}})
	ids(doc) == {"RS001"}
}

test_dangerous_capability_denied if ids(pod([with_sc({"capabilities": {"add": ["SYS_ADMIN"]}})])) == {"RS006"}

test_net_bind_service_allowed if ids(pod([with_sc({"capabilities": {"add": ["NET_BIND_SERVICE"]}})])) == set()

test_host_namespaces_denied if {
	doc := object.union(pod([safe_container]), {"spec": {"hostNetwork": true, "hostPID": true}})
	ids(doc) == {"RS007"}
}

test_host_path_denied if {
	doc := object.union(pod([safe_container]), {"spec": {"volumes": [{"name": "h", "hostPath": {"path": "/"}}]}})
	ids(doc) == {"RS008"}
}

test_image_pinning if {
	cases := {
		"nginx": {"RS009"},
		"nginx:latest": {"RS009"},
		"registry:5000/nginx": {"RS009"},
		"registry:5000/nginx:1.2": set(),
		"nginx@sha256:abc": set(),
	}
	every image, want in cases {
		ids(pod([object.union(safe_container, {"image": image})])) == want
	}
}

test_missing_limits_denied if ids(pod([object.remove(safe_container, {"resources"})])) == {"RS010"}

test_cronjob_template_checked if {
	doc := {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [with_sc({"privileged": true})]}}}}}}
	vs := validation.violations with input as doc
	{v.path | some v in vs} == {"/spec/jobTemplate/spec/template/spec/containers/0/securityContext/privileged"}
}

test_unreadable_containers_fail_closed if {
	every containers in ["oops", [], ["oops"], null] {
		"RS000" in ids(pod(containers))
	}
}

test_other_kinds_are_not_applicable if {
	doc := {"kind": "Service", "spec": {}}
	not validation.applicable with input as doc
	not validation.allow with input as doc
}
