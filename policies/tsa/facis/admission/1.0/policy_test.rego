package facis.admission

import future.keywords.every
import future.keywords.if
import future.keywords.in

base := {"bundle": {"revision": "t1"}, "config": {"require_run_as_non_root": false}}

strict := {"bundle": {"revision": "t2"}, "config": {"require_run_as_non_root": true}}

pod(spec) := {"review": {"kind": {"group": "", "version": "v1", "kind": "Pod"}, "object": {"spec": spec}}}

deployment(spec) := {"review": {"kind": {"group": "apps", "version": "v1", "kind": "Deployment"}, "object": {"spec": {"template": {"spec": spec}}}}}

plain := {"containers": [{"name": "app", "image": "x"}]}

with_context(context) := {"containers": [{"name": "app", "securityContext": context}]}

# refused: the decision for the input denies with exactly this code, as Gatekeeper's violation does.
refused(request, dat, code) if {
	d := decision with input as request with data.bundle as dat.bundle with data.config as dat.config
	d.allow == false
	d.bundle_revision == dat.bundle.revision
	count(d.violations) == 1
	startswith(d.violations[0], code)
	contains(d.violations[0], dat.bundle.revision)
	v := violation with input as request with data.bundle as dat.bundle with data.config as dat.config
	{m | some x in v; m := x.msg} == {m | some m in d.violations}
}

admitted(request, dat) if {
	d := decision with input as request with data.bundle as dat.bundle with data.config as dat.config
	d == {"allow": true, "bundle_revision": dat.bundle.revision, "violations": []}
	v := violation with input as request with data.bundle as dat.bundle with data.config as dat.config
	count(v) == 0
}

test_plain if admitted(pod(plain), base)

test_plain_deployment if admitted(deployment(plain), base)

test_privileged if refused(pod(with_context({"privileged": true})), base, "ADM-PRIVILEGED")

test_not_privileged if admitted(pod(with_context({"privileged": false})), base)

test_privileged_in_a_deployment if refused(deployment(with_context({"privileged": true})), base, "ADM-PRIVILEGED")

test_privileged_init if {
	refused(pod(object.union(plain, {"initContainers": [{"name": "init", "securityContext": {"privileged": true}}]})), base, "ADM-PRIVILEGED")
}

test_privileged_ephemeral if {
	refused(pod(object.union(plain, {"ephemeralContainers": [{"name": "debug", "securityContext": {"privileged": true}}]})), base, "ADM-PRIVILEGED")
}

test_host_namespaces if {
	every field in ["hostNetwork", "hostPID", "hostIPC"] {
		refused(pod(object.union(plain, {field: true})), base, "ADM-HOST-NAMESPACE")
	}
}

test_host_path if {
	refused(pod(object.union(plain, {"volumes": [{"name": "root", "hostPath": {"path": "/"}}]})), base, "ADM-HOST-PATH")
}

test_other_volume if admitted(pod(object.union(plain, {"volumes": [{"name": "tmp", "emptyDir": {}}]})), base)

test_root_is_the_zones_choice if admitted(pod(plain), base)

test_root if refused(pod(plain), strict, "ADM-RUN-AS-ROOT")

test_non_root_container if admitted(pod(with_context({"runAsNonRoot": true})), strict)

test_non_root_pod if admitted(pod(object.union(plain, {"securityContext": {"runAsNonRoot": true}})), strict)

test_container_overrides_the_pod if {
	refused(pod(object.union(with_context({"runAsNonRoot": false}), {"securityContext": {"runAsNonRoot": true}})), strict, "ADM-RUN-AS-ROOT")
}

test_unknown_kind if {
	refused({"review": {"kind": {"group": "", "version": "v1", "kind": "ConfigMap"}, "object": {}}}, base, "ADM-KIND")
}

# The probe of the bundle sidecar: an empty input is refused, under the bundle's revision.
test_probe if refused({}, base, "ADM-KIND")
