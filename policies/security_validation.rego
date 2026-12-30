# Decides which security rules a Kubernetes workload breaks.
# Add organisation rules by defining more `violations` in this package.
package regoshield.validation

import data.regoshield.lib

# Rego gotcha: in `not f(x.y)`, a missing x.y makes the whole rule undefined, so
# the check silently passes. Always negate a helper that takes the container.

default allow := false

allow if {
	lib.is_workload
	count(violations) == 0
}

default applicable := false

applicable if lib.is_workload

violation(id, severity, path, container, message) := {
	"id": id,
	"severity": severity,
	"path": path,
	"container": container,
	"message": message,
}

# RS000: fail closed when the containers cannot be read.
violations contains violation("RS000", "high", lib.base, "", "No readable containers list, so this workload cannot be checked") if {
	lib.is_workload
	not has_containers
}

has_containers if {
	cs := lib.pod_spec.containers
	is_array(cs)
	count(cs) > 0
	every c in cs { is_object(c) }
}

violations contains violation("RS001", "high", path, c.name, msg) if {
	some c in lib.containers
	c.sc.privileged == true
	path := sprintf("%s/securityContext/privileged", [c.path])
	msg := sprintf("Container '%s' is privileged", [c.name])
}

violations contains violation("RS002", "high", path, c.name, msg) if {
	some c in lib.containers
	lib.effective(c, "runAsUser") == 0
	path := sprintf("%s/securityContext/runAsUser", [c.path])
	msg := sprintf("Container '%s' runs as root (runAsUser: 0)", [c.name])
}

violations contains violation("RS003", "medium", path, c.name, msg) if {
	some c in lib.containers
	not enforces_nonroot(c)
	path := sprintf("%s/securityContext/runAsNonRoot", [c.path])
	msg := sprintf("Container '%s' does not enforce runAsNonRoot", [c.name])
}

violations contains violation("RS004", "high", path, c.name, msg) if {
	some c in lib.containers
	not c.sc.allowPrivilegeEscalation == false
	path := sprintf("%s/securityContext/allowPrivilegeEscalation", [c.path])
	msg := sprintf("Container '%s' allows privilege escalation", [c.name])
}

violations contains violation("RS005", "medium", path, c.name, msg) if {
	some c in lib.containers
	not drops_all(c)
	path := sprintf("%s/securityContext/capabilities/drop", [c.path])
	msg := sprintf("Container '%s' does not drop ALL capabilities", [c.name])
}

enforces_nonroot(c) if lib.effective(c, "runAsNonRoot") == true

drops_all(c) if "ALL" in c.sc.capabilities.drop

violations contains violation("RS006", "high", path, c.name, msg) if {
	some c in lib.containers
	some cap in c.sc.capabilities.add
	not cap in lib.safe_capabilities
	path := sprintf("%s/securityContext/capabilities/add", [c.path])
	msg := sprintf("Container '%s' adds capability %v", [c.name, cap])
}

violations contains violation("RS007", "high", path, "", msg) if {
	some ns in lib.host_namespaces
	lib.pod_spec[ns] == true
	path := sprintf("%s/%s", [lib.base, ns])
	msg := sprintf("Pod shares a host namespace (%s: true)", [ns])
}

violations contains violation("RS008", "high", path, "", msg) if {
	some i, v in lib.as_array(object.get(lib.pod_spec, "volumes", []))
	hp := v.hostPath
	path := sprintf("%s/volumes/%d/hostPath", [lib.base, i])
	msg := sprintf("Volume '%s' mounts the host path '%s'", [
		object.get(v, "name", "?"),
		object.get(lib.as_object(hp), "path", "?"),
	])
}

violations contains violation("RS009", "medium", path, c.name, msg) if {
	some c in lib.containers
	image := object.get(c.spec, "image", "")
	not pinned(image)
	path := sprintf("%s/image", [c.path])
	msg := sprintf("Container '%s' uses an unpinned image '%v'", [c.name, image])
}

pinned(image) if contains(image, "@sha256:")

pinned(image) if {
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	[_, tag] := split(last, ":")
	not tag in {"", "latest"}
}

violations contains violation("RS010", "medium", path, c.name, msg) if {
	some c in lib.containers

	# Kubernetes does not allow resources on ephemeral containers.
	c.field != "ephemeralContainers"
	some resource in {"cpu", "memory"}
	not has_limit(c, resource)
	path := sprintf("%s/resources/limits/%s", [c.path, resource])
	msg := sprintf("Container '%s' has no %s limit", [c.name, resource])
}

violations contains violation("RS011", "medium", path, c.name, msg) if {
	some c in lib.containers
	not safe_seccomp(c)
	path := sprintf("%s/securityContext/seccompProfile", [c.path])
	msg := sprintf("Container '%s' has no RuntimeDefault or Localhost seccomp profile", [c.name])
}

has_limit(c, resource) if _ = c.spec.resources.limits[resource]

safe_seccomp(c) if lib.effective(c, "seccompProfile").type in lib.safe_seccomp
