# RegoShield rules

## RS000 Workload cannot be checked
The pod spec has no readable `containers` list, so no security rule can be evaluated. RegoShield fails closed instead of reporting a pass.
Fix: make `spec.containers` (or `spec.template.spec.containers`) a non-empty list of containers.

## RS001 Privileged container
A privileged container has nearly all the power of root on the node: every capability, access to host devices, and weakened isolation. An attacker who takes over the container can usually take over the node.
Fix: set `securityContext.privileged: false` or remove the field. If the app needs one specific power, grant a single capability after review.

## RS002 Container runs as root
`runAsUser: 0` runs the process as root. If the attacker escapes the container through a kernel or runtime bug, they may be root on the host. A container-level value overrides the pod-level value.
Fix: use a non-zero UID such as `runAsUser: 10001`, and make sure the image files are readable by that user. Apps that listen on ports below 1024 may need a higher port.

## RS003 Non-root not enforced
Without `runAsNonRoot: true`, Kubernetes starts the container even if the image defaults to root. The setting makes the kubelet refuse such an image.
Fix: set `runAsNonRoot: true` on the pod or container. If the image defaults to root, also set `runAsUser` to a non-zero UID or use an unprivileged image, otherwise the container will not start.

## RS004 Privilege escalation allowed
Unless `allowPrivilegeEscalation: false` is set, a process can gain more privileges than its parent, for example through setuid binaries such as sudo. Setting it to false turns on the Linux no_new_privs flag.
Fix: set `securityContext.allowPrivilegeEscalation: false` on every container. It cannot be set at pod level.

## RS005 Capabilities not dropped
Container runtimes grant a default set of Linux capabilities that most apps never use. Each one widens what an attacker can do.
Fix: set `securityContext.capabilities.drop: ["ALL"]` on every container. Add back only what is needed; NET_BIND_SERVICE is the only one RegoShield accepts.

## RS006 Dangerous capability added
The container adds a Linux capability such as SYS_ADMIN, NET_ADMIN, SYS_PTRACE or NET_RAW. SYS_ADMIN is close to full root.
Fix: remove the capability from `capabilities.add`. If the app truly needs it, document the exception and isolate the workload.

## RS007 Host namespace shared
`hostNetwork`, `hostPID` or `hostIPC` removes the wall between the pod and the node. The pod can reach node-local network services, see host processes, or read shared memory.
Fix: remove the field. Use a Service or Ingress in place of `hostNetwork`. Some node agents, such as CNI plugins and monitoring daemons, do need it and should be reviewed as exceptions.

## RS008 hostPath volume
A `hostPath` volume mounts the node's filesystem into the pod. Paths such as `/`, `/etc` or the container runtime socket can lead straight to node takeover.
Fix: use a PersistentVolumeClaim, ConfigMap, Secret, projected volume or emptyDir. There is no automatic patch, because the right storage depends on the app.

## RS009 Unpinned image
An image with no tag, or with `latest`, can change without any change in Git. Two nodes may run different code, and rollbacks become unreliable.
Fix: use a specific version tag, or better a digest: `image: nginx@sha256:<digest>`. There is no automatic patch, because only you know the right version.

## RS010 Missing CPU or memory limit
A container without limits can use up the node's resources and starve other workloads, whether through a bug or denial of service.
Fix: set `resources.limits.cpu` and `resources.limits.memory` from measured usage. There is no automatic patch, because a wrong memory limit causes OOMKilled restarts and a wrong CPU limit causes throttling.

## RS011 Seccomp profile missing
Seccomp filters which system calls a container can make. Without a profile, the container can reach more of the kernel's attack surface.
Fix: set `securityContext.seccompProfile.type: RuntimeDefault` on the pod or container. `Localhost` with a custom profile is also accepted.
