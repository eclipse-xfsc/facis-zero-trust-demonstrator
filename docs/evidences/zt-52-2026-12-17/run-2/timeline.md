# Policy engine, TRAIN resolver and verification service away: 2026-12-17T15:36:19Z
context kind-ztd-zt52, commit f2f8ad9c
== ZtdGuardDependencyDown (ztd-data/ztd-policy-evaluator)
PASS  ZtdGuardDependencyDown before: ztd-data/ztd-policy-evaluator available, the alert not active
PASS  ZtdGuardDependencyDown before: the request is served
ztd-data/ztd-policy-evaluator scaled to 0 at 15:36:20 UTC
PASS  ZtdGuardDependencyDown for zone kind firing at 15:36:35 UTC, 15 s after the scale to 0, also in ALERTS{ztd_source="collector"}
PASS  ZtdGuardDependencyDown outage: the request refused, no resource data: {"http":"503","body":"{\"requestId\":\"fail-closed-153636-1\",\"correlationId\":\"fail-closed-153636-1\",\"source\":\"sample\",\"mode\":\"token\",\"outcome\":\"unavailable\",\"reasonCode\":\"TOKEN_RESOURCE_UNAVAILABLE\",\"explanation\":\"The Resource could not verify tokens or was unavailable.\",\"timestamp\":\"2026-12-17T15:36:36.927856552Z\",\"safeData\":{}} "}
PASS  ZtdGuardDependencyDown recovery: ztd-data/ztd-policy-evaluator available again, the alert resolved 19 s after the scale back
PASS  ZtdGuardDependencyDown recovery: the request served again
== TrainResolverDown (ztd-mgmt/ztd-tcr)
PASS  TrainResolverDown before: ztd-mgmt/ztd-tcr available, the alert not active
ztd-mgmt/ztd-tcr scaled to 0 at 15:36:56 UTC
PASS  TrainResolverDown for zone kind firing at 15:37:16 UTC, 20 s after the scale to 0, also in ALERTS{ztd_source="collector"}
PASS  TrainResolverDown recovery: ztd-mgmt/ztd-tcr available again, the alert resolved 38 s after the scale back
== VerificationServiceDown (zt52-vs/verification-service)
PASS  VerificationServiceDown before: zt52-vs/verification-service available, the alert not active
zt52-vs/verification-service scaled to 0 at 15:37:55 UTC
PASS  VerificationServiceDown for zone kind firing at 15:38:15 UTC, 20 s after the scale to 0, also in ALERTS{ztd_source="collector"}
PASS  VerificationServiceDown recovery: zt52-vs/verification-service available again, the alert resolved 12 s after the scale back
