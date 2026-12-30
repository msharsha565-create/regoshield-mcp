# Produces a JSON Patch (RFC 6902) for the rules with one safe, obvious fix.
# RS008, RS009 and RS010 need a human decision, so they are never patched.
package regoshield.mutation

import data.regoshield.lib

# UID used when a workload explicitly asks for root.
nonroot_uid := 10001

patches contains {"op": "add", "path": path, "value": fixed_pod_sc} if {
	lib.is_workload
	count(lib.containers) > 0
	fixed_pod_sc != object.get(lib.pod_spec, "securityContext", {})
	path := sprintf("%s/securityContext", [lib.base])
}

patches contains {"op": "add", "path": path, "value": fixed} if {
	some c in lib.containers
	fixed := fixed_sc(c)
	fixed != object.get(c.spec, "securityContext", {})
	path := sprintf("%s/securityContext", [c.path])
}

patches contains {"op": "remove", "path": path} if {
	some ns in lib.host_namespaces
	lib.pod_spec[ns] == true
	path := sprintf("%s/%s", [lib.base, ns])
}

fixed_pod_sc := object.union_n([
	lib.pod_sc,
	{"runAsNonRoot": true},
	uid_fix(lib.pod_sc),
	{"seccompProfile": profile | profile := {"type": "RuntimeDefault"}; not pod_seccomp_ok},
])

pod_seccomp_ok if lib.pod_sc.seccompProfile.type in lib.safe_seccomp

fixed_sc(c) := object.union_n([
	object.remove(c.sc, {"capabilities"}),
	{"allowPrivilegeEscalation": false, "capabilities": fixed_caps(c)},
	{"privileged": false | c.sc.privileged == true},
	{"runAsNonRoot": true | lib.has_key(c.sc, "runAsNonRoot")},
	uid_fix(c.sc),
	{"seccompProfile": {"type": "RuntimeDefault"} | container_seccomp_bad(c)},
])

container_seccomp_bad(c) if {
	lib.has_key(c.sc, "seccompProfile")
	not container_seccomp_ok(c)
}

container_seccomp_ok(c) if c.sc.seccompProfile.type in lib.safe_seccomp

uid_fix(sc) := {"runAsUser": nonroot_uid} if sc.runAsUser == 0

uid_fix(sc) := {} if not sc.runAsUser == 0

fixed_caps(c) := object.union({"drop": ["ALL"]}, {"add": kept | count(kept) > 0}) if {
	kept := [cap | some cap in c.sc.capabilities.add; cap in lib.safe_capabilities]
}
