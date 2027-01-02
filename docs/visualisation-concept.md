# Visualisation concept

| | |
|---|---|
| Document | VC01, version 0.6, dated 1 December 2026 |
| Sent to FACIS | 30 November 2026 |
| FACIS answer | 1 December 2026: "Preliminary conditional approval, subject to final technical review." |
| Final approval | Open |
| Published here | 1 January 2027 |

The interface was being built before the concept was sent, so the approval does not precede the
implementation as the acceptance criterion asks. That order needs FACIS's explicit acceptance.

## What the built interface does differently

- It has a fifth view, **Security feed**, for the live security state that the concept placed in the others.
- The **Participant** view is called **Zone A reports**.
- The feed's route and staleness limit, open in the concept (VC-A3), are in
  [Application security feed](application-security-feed.md): 300 seconds per source.

The concept follows as it was sent.

## The concept

This concept defines the WP10 screen structure, value display and interaction rules for client approval. The UI explains request outcomes using service events and approved interfaces. It specifies presentation and application integration, not the implementation of security engines. Live and fixture results remain visibly distinct.

![Wireframe of the Journey view](assets/visualisation-concept-journey.png)

Figure 1. Illustrative Journey view. The Register stage shows client confirmation on the provisioned path. Operators start runs and observers follow them. Each run identifies its evidence mode.

| **View** | **Purpose** |
|----|----|
| Journey | Select an approved scenario, follow its stages and understand the result. |
| Participant | Watch actual bootstrap state, attempt count and history; request a token-mode report or a confirmed shared reset when authorized. |
| Evidence | Inspect correlated decisions, trust values and measurement comparisons with provenance. |
| Configuration | Track a change through review and publication. Issuer submission stays disabled pending its IF-06 kind and route. Once enabled, show the receipt beside the timestamped public read. |

ZT-05/08/15/42/43/44/78/79, with journey links to ZT-09/46/81. The UI and UIBUILDER flows run in the existing ORCE deployment on IONOS. The zones supply security events.

## Values and trustworthy presentation

| **Displayed value** | **Meaning and source** | **Missing or failed input** |
|----|----|----|
| Connection status | IF-01 channel_state: connecting, handshake, attested, draining, closed, refused or lost. | UNKNOWN when the feed is stale or disconnected; retain historical records only as history. |
| Expected and observed measurement | Show the peer, its published TEEM-sha256 values, the observed value and the verifier’s result. Identify mocked TEE measurements. | No published value means verification fails closed. If evidence is missing from the feed, display unavailable. |
| Credential state | Sanitized issuer/profile and verification, issuance, presentation or revocation outcome from the relevant service. | Not observed or unavailable; never display credential secrets or raw tokens. |
| TRAIN context | Show the zone, framework and published issuer values read directly from public TRAIN HTTPS. Label failed reads unavailable. | A public read shows what was published. Trust resolution and signature verification each require their own result. |
| Communication decision | Allowed/denied result, original reason code and applicable policy rule. | A network error is unavailable, not an authorization denial or permission. |
| Messages and response | Request stage, sent/blocked state and permitted resource result. Full report and summary remain distinct. | Do not show later stages as successful after an earlier refusal. |
| Participant progress | Actual /state fields: mode, state, attempt, lastErrorCode and timestamped history. | Show last observation time and connectivity failure; polling failure does not trigger reset. |
| Run and evidence identity | run_id identifies a journey; correlation_id links a request across services. Preserve source, seq and ts. | Do not invent cross-service correlation when the source supplies none. |

### Live feed behavior

For the whole security-state view, read /v2/snapshot and stream /v2/events. The v1 paths /snapshot and /events omit Participant, Resource and policy-evaluator events. Deduplicate by (run_id, seq) and preserve per-source ordering. On a gap or stale feed show UNKNOWN. On reconnect, fetch a fresh snapshot and resume from as_of_seq + 1.

ORCE runs on IONOS outside the zone meshes. The route from ORCE to the v2 feed is still to be determined. Confirm the access route and staleness threshold with the first real zone event. Show VIS-STALE or VIS-DISCONNECTED as applicable.

## Interaction and FACIS visual language

### Screen design

Use the supplied FACIS logo and favicons, a cool gray canvas (#E1E7EF), white content surfaces and blue primary actions (#005FFF). Retain the current Journey, Participant, Evidence and Configuration navigation. The purpose is a clear ZTD interface using the FACIS visual language; the business flow is the Zero Trust journey.

Use a readable sans-serif typeface, restrained spacing and rounded controls. Each screen has one principal task. Show stage changes progressively through the journey diagram, with subtle motion and a reduced-motion option. Status always includes text or an icon as well as color. Illustrations explain the service path without implying that the UI makes the security decision.

| **Viewer state** | **Available behavior** |
|----|----|
| Operator | Watch all views; choose approved inputs; start journeys, request reports, confirm resets and submit permitted changes. Server-side authorization remains mandatory. |
| Observer | Read journeys, Participant state, results and evidence. Mutation controls are disabled with an explanation; backend calls attempting mutation are refused. |
| Logged out or expired | Redirect sign-in to Keycloak. Explain expired sessions and require re-authentication before actions. Logout ends the application and identity-provider sessions. |
| Authenticated without a valid role | Show denied state. Do not infer operator rights from a successful sign-in. |

### Feedback and accessibility

Place validation errors beside the affected field, retain the entered value and focus the first invalid input. Use a separate page-level notice for service or session failures. Show pending requests, prevent duplicate actions and confirm shared resets. Keyboard navigation, visible focus, associated field labels and readable narrow-screen layouts are design requirements; this draft does not claim a completed accessibility certification.

### Evidence labels

Every run visibly identifies Live, Fixture or Controlled test, its environment and observation time. A live Participant response proves that service interaction only. It does not make unobserved registration, wallet, attestation or guard stages live. Historical successful values remain available in history, not as a current green status after feed loss.

## Design scope and approval decisions

| **Area** | Design requirement and validation boundary |
|----|----|
| UI structure and branding | Use the four-view structure, FACIS assets and inline field validation. Validate the installed interface separately from concept approval. |
| Participant integration | Present state, timestamped history, shared reset and token-mode responses. Validate these functions on the target environment. |
| Whole security-state feed | Use v2 events from the target environment, including Participant, Resource and policy-evaluator events. Verify connectivity from ORCE before marking the view live. |
| Trust and attestation values | Show the observed measurement against the peer’s published set and display the verifier’s result. During rollout the set includes both old and new values. After convergence the old value is pruned. |
| Configuration and wallet | CI01 describes the issuer receipt and independent public read. UJ01 covers wallet presentation and the proposed issuance journey. Issuance still needs an approved contract. |

| **Decision** | **Requested review** |
|----|----|
| VC-A1 | Approve the four-view structure, wireframe and FACIS visual treatment, or identify specific changes. |
| VC-A2 | Approve the displayed value set, source labels, UNKNOWN behavior and separation of live/fixture evidence. |
| VC-A3 | Confirm the route from IONOS ORCE to the whole-state v2 feed and its staleness threshold with the first real zone event. |

Approval record: reviewer, date, accepted document version and any conditions to be recorded in the project review. Status at issue: pending. Document approval does not certify implementation, deployment or acceptance-test completion.

ZT-42/79 share one concept review and evidence record. Publish the approved wireframes and concept in the project documentation and GitHub Pages. ZT-44/78 also require runnable examples showing measured values and refusal reasons.

### Reference basis

SRS sections 3.1.6 and 5.5.3; Annex A acceptance criteria; Technical Development Requirements.

IF-01 event, snapshot and feed specifications, ADR-0011 §4.2, the identity model, scenario specification and FAP UI General Guideline.
