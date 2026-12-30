# Concepts

## Policy drift between Git and the cluster
Drift means the live cluster no longer matches the manifests in Git. Common causes are manual `kubectl edit` or `kubectl patch` during an incident, a Helm upgrade with different values, and admission webhooks that change objects. Drift is most dangerous when it silently weakens security, such as a container becoming privileged.
Detect it by comparing the Git manifest with `kubectl get <resource> -o yaml`. Fix it by applying the Git version again, or by committing the change if it was intended. GitOps tools such as Argo CD and Flux can do this continuously.

## Pod Security Standards
Kubernetes defines three levels: Privileged (no limits), Baseline (blocks known privilege escalations) and Restricted (current hardening best practice). They are enforced per namespace by Pod Security Admission, using the label `pod-security.kubernetes.io/enforce: restricted`. RegoShield covers the main Restricted controls and adds image pinning and resource limits. It does not cover every control in the standard.

## Admission control with OPA Gatekeeper and Kyverno
RegoShield checks manifests before deployment. It does not block anything inside the cluster. For enforcement at the API server, use an admission controller such as OPA Gatekeeper, Kyverno or a ValidatingAdmissionPolicy. Use both: early feedback in CI and enforcement in the cluster.

## Conflicts between validating and mutating policies
A mutation can produce an object that a validation rule rejects, or two mutations can undo each other. RegoShield tests this in Rego: the patched object must pass every auto-fixable rule, and patching it a second time must change nothing.

## Writing and testing custom Rego rules
Add a `.rego` file to the policy folder with `package regoshield.validation` and define `violations contains violation(id, severity, path, container, message) if { ... }`. Write tests in a `_test.rego` file and run `opa test ./policies`. Be careful with negation: in `not f(x.y)`, a missing `x.y` can make the whole rule undefined, so the check silently passes. Negate a helper rule that takes the whole container.
