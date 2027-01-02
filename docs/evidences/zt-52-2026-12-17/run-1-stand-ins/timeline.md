# Policy engine, TRAIN resolver and verification service away: 2026-12-17T15:24:25Z
context kind-ztd-zt52, commit 1bc085f3
== ZtdGuardDependencyDown (ztd-data/ztd-policy-evaluator)
PASS  ZtdGuardDependencyDown before: ztd-data/ztd-policy-evaluator available, the alert not active
PASS  ZtdGuardDependencyDown before: the request is served
ztd-data/ztd-policy-evaluator scaled to 0 at 15:24:26 UTC
PASS  ZtdGuardDependencyDown for zone kind firing at 15:24:45 UTC, 19 s after the scale to 0, also in ALERTS{ztd_source="collector"}
PASS  ZtdGuardDependencyDown outage: the request refused, no resource data: {"http":"503","body":"{\"requestId\":\"fail-closed-152446-1\",\"correlationId\":\"fail-closed-152446-1\",\"source\":\"sample\",\"mode\":\"token\",\"outcome\":\"unavailable\",\"reasonCode\":\"TOKEN_RESOURCE_UNAVAILABLE\",\"explanation\":\"The Resource could not verify tokens or was unavailable.\",\"timestamp\":\"2026-12-17T15:24:47.004595042Z\",\"safeData\":{}} "}
PASS  ZtdGuardDependencyDown recovery: ztd-data/ztd-policy-evaluator available again, the alert resolved 19 s after the scale back
PASS  ZtdGuardDependencyDown recovery: the request served again
== TrainResolverDown (zt52-stand-ins/ztd-tcr)
PASS  TrainResolverDown before: zt52-stand-ins/ztd-tcr available, the alert not active
zt52-stand-ins/ztd-tcr scaled to 0 at 15:25:07 UTC
PASS  TrainResolverDown for zone kind firing at 15:25:25 UTC, 18 s after the scale to 0, also in ALERTS{ztd_source="collector"}
PASS  TrainResolverDown recovery: zt52-stand-ins/ztd-tcr available again, the alert resolved 11 s after the scale back
== VerificationServiceDown (zt52-stand-ins/verification-service)
PASS  VerificationServiceDown before: zt52-stand-ins/verification-service available, the alert not active
zt52-stand-ins/verification-service scaled to 0 at 15:25:37 UTC
PASS  VerificationServiceDown for zone kind firing at 15:25:55 UTC, 18 s after the scale to 0, also in ALERTS{ztd_source="collector"}
PASS  VerificationServiceDown recovery: zt52-stand-ins/verification-service available again, the alert resolved 11 s after the scale back
