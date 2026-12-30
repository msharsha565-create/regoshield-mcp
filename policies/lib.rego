# Shared helpers: find the pod spec inside any built-in workload kind.
package regoshield.lib

as_object(x) := x if is_object(x)

as_object(x) := {} if not is_object(x)

as_array(x) := x if is_array(x)

as_array(x) := [] if not is_array(x)

template_kinds := {
	"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
	"ReplicationController", "Job",
}

# JSON Pointer segments that lead to the pod spec.
spec_path := ["spec"] if input.kind == "Pod"

spec_path := ["spec", "template", "spec"] if input.kind in template_kinds

spec_path := ["spec", "jobTemplate", "spec", "template", "spec"] if input.kind == "CronJob"

is_workload if spec_path

pod_spec := as_object(object.get(input, spec_path, {}))

pod_sc := as_object(object.get(pod_spec, "securityContext", {}))

base := concat("", ["/", concat("/", spec_path)])

container_fields := {"containers", "initContainers", "ephemeralContainers"}

# Every container of every type, with its JSON Pointer and security context.
containers contains entry if {
	some field in container_fields
	some i, c in as_array(object.get(pod_spec, field, []))
	is_object(c)
	entry := {
		"path": sprintf("%s/%s/%d", [base, field, i]),
		"field": field,
		"name": object.get(c, "name", sprintf("%s[%d]", [field, i])),
		"spec": c,
		"sc": as_object(object.get(c, "securityContext", {})),
	}
}

# Container-level settings override pod-level ones, as in Kubernetes.
effective(entry, key) := entry.sc[key]

effective(entry, key) := pod_sc[key] if not has_key(entry.sc, key)

has_key(obj, key) if _ = obj[key]

safe_capabilities := {"NET_BIND_SERVICE"}

host_namespaces := {"hostNetwork", "hostPID", "hostIPC"}

safe_seccomp := {"RuntimeDefault", "Localhost"}
