# The admission policy Gatekeeper loads from the XFSC TSA policy service (docs/tsa-policy.md,
# "Gatekeeper"). One policy, read by both: the TSA evaluates it as it is ("decision"), and the loader
# gives Gatekeeper the same Rego and data as a ConstraintTemplate ("violation"). Input is the object
# Gatekeeper reviews, as input.review. data.config is the zone's configuration and
# data.bundle.revision the publisher's; the policy may read nothing else of data.
# OPA v0.58 (the TSA's), hence the future keywords.
package facis.admission

import future.keywords.contains
import future.keywords.if
import future.keywords.in

revision := data.bundle.revision

# The pod spec of a Pod or of a pod-template workload, and every container in it.
pod_spec := input.review.object.spec if {
	input.review.kind.kind == "Pod"
}

pod_spec := input.review.object.spec.template.spec if {
	input.review.kind.kind in {"Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job"}
}

containers contains c if {
	some field in ["containers", "initContainers", "ephemeralContainers"]
	some c in object.get(pod_spec, field, [])
}

setting(c, name) := object.get(object.get(c, "securityContext", {}), name, null)

problem contains sprintf("ADM-PRIVILEGED: container %q is privileged", [c.name]) if {
	some c in containers
	setting(c, "privileged") == true
}

problem contains sprintf("ADM-HOST-NAMESPACE: the pod shares the node's %s", [field]) if {
	some field in ["hostNetwork", "hostPID", "hostIPC"]
	object.get(pod_spec, field, false) == true
}

problem contains sprintf("ADM-HOST-PATH: volume %q mounts a path of the node", [v.name]) if {
	some v in object.get(pod_spec, "volumes", [])
	v.hostPath
}

# The pod's setting counts for a container that does not set its own.
problem contains sprintf("ADM-RUN-AS-ROOT: container %q may run as root", [c.name]) if {
	data.config.require_run_as_non_root == true
	some c in containers
	not runs_as_non_root(c)
}

runs_as_non_root(c) if {
	setting(c, "runAsNonRoot") == true
}

runs_as_non_root(c) if {
	setting(c, "runAsNonRoot") == null
	setting(pod_spec, "runAsNonRoot") == true
}

# An object of another kind than the ones above is not this policy's to decide, so it is refused: the
# constraint selects exactly these kinds.
problem contains "ADM-KIND: not a kind this policy decides" if {
	not pod_spec
}

# Gatekeeper's answer.
violation contains {"msg": sprintf("%s (policy facis/admission, revision %s)", [p, revision])} if {
	some p in problem
}

# The TSA's answer.
decision := {
	"allow": count(problem) == 0,
	"bundle_revision": revision,
	"violations": [v.msg | some v in violation],
}
