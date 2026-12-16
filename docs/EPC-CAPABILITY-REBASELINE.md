# EPC Capability Rebaseline

This document is the authoritative EPC capability baseline for subsequent
development. It records what the repository actually supports and separately
marks what is synthetically verified, historically accepted, replayed at the
current revision, offline-ready and Agent-evaluated. It does not use
arbitrary completion percentages.

## Status vocabulary

| Status | Meaning |
| --- | --- |
| `IMPLEMENTED` | Executable producer or workflow exists |
| `PARTIALLY_IMPLEMENTED` | A bounded subset exists with named exclusions |
| `NOT_IMPLEMENTED` | No executable evidence producer exists |
| `VERIFIED` | Positive and negative synthetic tests pass |
| `PARTIALLY_VERIFIED` | Some positive or negative coverage exists |
| `NOT_VERIFIED` | No applicable verification |
| `REVIEWED_LOCAL` | Local references explain the supported scope |
| `PARTIAL_LOCAL` | Local references cover part of the scope |
| `MISSING_LOCAL` | No sufficient local explanation |
| `ACCEPTED_HISTORICAL` | Previously accepted real evidence |
| `REPLAYED` | Replayed at the delivered revision |
| `NOT_OBSERVED` | Not present in the available evidence |
| `NOT_APPLICABLE` | Outside the supported scope |

## Capability matrix

| Capability | Owner | Knowledge | Implementation | Synthetic | Historical real | Current real | Offline | Troubleshooting | Agent evaluation | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| EPC architecture | `docs/IMS-EPC-EVIDENCE-KNOWLEDGE.md`, EPC references | `PARTIAL_LOCAL` | Knowledge only | N/A | N/A | N/A | `VERIFIED` | Knowledge-only | EPC pilot | High |
| S1AP | `skills/protocol/s1ap` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` (41) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| NAS-EPS | `skills/protocol/nas-eps` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` (42) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| S6a/S6d | `skills/protocol/diameter-epc` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` (35) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| GTPv2-C | `skills/protocol/gtpv2` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` (139) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| GTP-U | `skills/protocol/gtpu` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` (69) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Authentication | NAS-EPS + Diameter EPC | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| NAS security | `skills/protocol/nas-eps` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| EPS Attach | `skills/domain/epc-procedures` | `REVIEWED_LOCAL` | `IMPLEMENTED` | `VERIFIED` (30) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| PDN connectivity | `epc-procedures` default bearer | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` (59) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Default bearer | `epc-procedures` default bearer | `REVIEWED_LOCAL` | `IMPLEMENTED` | `VERIFIED` (59) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| Dedicated bearer | `epc-procedures` control/attribution/timeline | `REVIEWED_LOCAL` | `IMPLEMENTED` | `VERIFIED` (70) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| QoS/TFT | `gtpv2` + `epc-procedures` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Paging | `s1ap` Paging + `epc-procedures` idle-mobility | `REVIEWED_LOCAL` | `IMPLEMENTED` (bounded; keyed identity projection and positive response association) | `VERIFIED` | `SYNTHETIC_POSITIVE` | `OBSERVED` (3 in `volte_call.pcap`; positive response not observed) | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| DDN | `gtpv2` DDN/DDA/DDN Failure Indication + `epc-procedures` | `REVIEWED_LOCAL` | `IMPLEMENTED` (bounded) | `VERIFIED` | `NOT_OBSERVED` | `OBSERVED` (request/ack; no Failure Indication) | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| Service Request | `nas-eps` service request/reject + `epc-procedures` | `REVIEWED_LOCAL` | `IMPLEMENTED` (classic; extended/control-plane identity-only; access recovery) | `VERIFIED` | `OBSERVED_POSITIVE` | `OBSERVED` (access recovery established in `volte_syntactical_error.pcapng` and `volte_8apr_100.pcap`) | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| TAU | `nas-eps` TAU + `epc-procedures` | `REVIEWED_LOCAL` | `IMPLEMENTED` (bounded) | `VERIFIED` | `NOT_OBSERVED` | `OBSERVED` (16 in `volte_8apr_100.pcap`) | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| Detach | `nas-eps` detach + `epc-procedures` | `REVIEWED_LOCAL` | `IMPLEMENTED` (bounded) | `VERIFIED` | `NOT_OBSERVED` | `OBSERVED` (3 across two captures) | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Context release | `epc-procedures` release narrative | `REVIEWED_LOCAL` | `IMPLEMENTED` | `VERIFIED` (138) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Mobility | `epc-procedures` idle-mobility + release narrative + session identity | `REVIEWED_LOCAL` | `IMPLEMENTED` (idle recovery, positive access/continuity/tunnel path; no handover/inter-MME) | `PARTIALLY_VERIFIED` | `SYNTHETIC_POSITIVE` | `PARTIAL` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Tunnel generations | `epc-procedures` lifecycle | `REVIEWED_LOCAL` | `IMPLEMENTED` | `VERIFIED` (97) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | Critical |
| Cross-protocol correlation | `ims_epc_correlation.py`, EPC domain links | `REVIEWED_LOCAL` | `IMPLEMENTED` | `VERIFIED` (78) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Failure-boundary analysis | `skills/orchestration/epc-failure-boundary` | `REVIEWED_LOCAL` | `PARTIALLY_IMPLEMENTED` | `VERIFIED` (60) | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Evidence review | `scripts/epc-evidence-review.py` | `REVIEWED_LOCAL` | `IMPLEMENTED` | `VERIFIED` | `ACCEPTED_HISTORICAL` | `REPLAYED` | `VERIFIED` | Evidence-assisted | EPC pilot | High |
| Offline routing | `docs/offline-routing.json` | `REVIEWED_LOCAL` | `IMPLEMENTED` (41 tasks) | `VERIFIED` (9) | N/A | N/A | `VERIFIED` | All modes | EPC pilot | High |
| Performance investigation | Foundation Linux references only | `PARTIAL_LOCAL` | `NOT_IMPLEMENTED` | `NOT_VERIFIED` | `NONE_RECORDED` | `NOT_OBSERVED` | Knowledge-only | Knowledge-only | Not covered | Medium |
| Agent evaluation | `tests/agent-evaluation` | `REVIEWED_LOCAL` | `IMPLEMENTED` Level B | `VERIFIED` | N/A | N/A | `VERIFIED` | N/A | EPC pilot (12) | High |
| CUPS/PFCP | `skills/protocol/pfcp` | `REVIEWED_LOCAL` (N4/5GC) | `PARTIALLY_IMPLEMENTED` (generic PFCP) | `VERIFIED` (66) | `NONE_RECORDED` | `NOT_OBSERVED` | `VERIFIED` | Evidence-assisted (5GC) | Not covered | Medium |

## EPC architecture knowledge

Local material explains UE, eNodeB, MME, HSS, SGW, PGW, PCRF/PCEF, PDN
connectivity, EPS bearers, mobility/session management and user-plane
forwarding. Interfaces distinguished: S1-MME, S1-U, S6a/S6d (bounded), S11,
S5/S8, SGi, Gx and N4/PFCP. The repository does not treat an interface as
implemented merely because it appears in an architecture diagram. EPC CUPS
separation is not assumed for every deployment.

Key local references:

- `docs/IMS-EPC-EVIDENCE-KNOWLEDGE.md`
- `skills/domain/epc-procedures/references/procedure-model.md`
- `skills/domain/epc-procedures/references/stage-map.md`
- `skills/domain/epc-procedures/references/session-control.md`

## S1AP

Implemented bounded subset: S1 Setup request/response/failure, Initial UE
Message, Uplink/Downlink NAS Transport, Initial Context Setup
request/response/failure, UE Context Release request/command/complete, E-RAB
Setup/Modify/Release request/response, E-RAB Release Indication and Paging.

Paging semantics: Paging is a non-UE-associated procedure with no direct success
response. The UE Identity Index Value and paging identity type are published; the
raw M-TMSI is never published. Repeated Paging observations stay separate.

Identity semantics: eNB-UE-S1AP-ID and MME-UE-S1AP-ID are distinct;
UE-context correlation is scoped by capture and SCTP association; E-RAB ID is
never a UE identity; NAS-PDU presence is preserved without NAS decoding.

Known unsupported: Handover preparation/resource allocation/notification,
Path Switch, Handover Cancel/Success, Reset and Error Indication are emitted
with the reviewed procedure name and `support_status: UNSUPPORTED`, with no
message identity. No handover or inter-MME mobility coverage is claimed.

Reference: `skills/protocol/s1ap/SKILL.md`; tests:
`skills/protocol/s1ap/tests/test_s1ap.py` (46).

## NAS-EPS

Implemented EMM subset: Attach request/accept/complete/reject, Identity
request/response, Authentication request/response/failure/reject, Security mode
command/complete/reject, EPS Service Request (classic special-header form),
Extended and Control plane service-request identities, Service Reject/Accept,
Tracking Area Update request/accept/complete/reject and Detach request/accept.
Implemented ESM subset: PDN Connectivity
request/reject, Activate Default EPS Bearer Context request/accept/reject,
Activate/Modify/Deactivate Dedicated EPS Bearer Context request/accept/reject,
ESM Information request/response and ESM Status.

Protection semantics: security header type and protection state are published;
ciphered inner messages stay `PROTECTED_INNER_MESSAGE_UNAVAILABLE`; IMSI, GUTI,
TMSI, RAND, AUTN, RES/XRES and keys are never read or published.

Bounded mobility semantics: EPS update type, active flag, service type, detach
type, switch-off, update result and TAI element count are published. TAU Complete
is required only when the Accept allocates a new temporary identity. Extended and
control-plane service-request variants are `IDENTITY_ONLY`; their procedure
semantics are not interpreted.

Known gaps: EMM Status, a complete ESM state machine, dedicated-bearer lifecycle
inference, inter-MME context transfer, SGW relocation and inter-RAT mobility are
not implemented.

Reference: `skills/protocol/nas-eps/SKILL.md`; tests:
`skills/protocol/nas-eps/tests/test_nas_eps.py` (51).

## Diameter S6a/S6d

Implemented: AIR/AIA (318) and ULR/ULA (316) under Application-ID 16777251,
with independent message, transaction, application-result and
authentication-information dimensions. Air/ULR command identity is exact;
base Result-Code and 3GPP Experimental-Result namespaces stay separate;
Vendor-ID 10415 is required for reviewed 3GPP codes.

Known unsupported: CLR/CLA (317), IDR/IDA (319), DSR/DSA (320), PUR/PUA (321),
NOR/NOA (322) and another reviewed S6a/S6d command (323) are
`KNOWN_UNSUPPORTED`. S6a-versus-S6d interface identity is `UNPROVED`.
Authentication vectors and subscription data are redacted or presence-only.
An unpaired AIR/AIA is not a timeout.

Reference: `skills/protocol/diameter-epc/SKILL.md` and
`references/standards.md`; tests: `test_diameter_epc.py` (35).

## GTPv2-C

Implemented: Echo, Create Session, Modify Bearer, Delete Session, Release Access
Bearers, Create Bearer, Update Bearer and Delete Bearer request/response, plus
Downlink Data Notification, DDN Acknowledgement and standalone DDN Failure
Indication, with GTPv2-C transaction correlation (`MATCHED`, `OPEN_REQUEST`,
`RESPONSE_ONLY`, `AMBIGUOUS`). Message-scope and bearer-scope Cause are separate;
header TEID states `ABSENT`/`ZERO`/`PRESENT` stay distinct; F-TEID, EBI, APN
presence, PDN type, PAA family, Bearer QoS, TFT presence and AMBR are bounded.

DDN semantics: a DDN acknowledgement is a control-plane response and never proves
Paging, UE response, access recovery or packet delivery. Message type 70 is
distinct from Cause 70; a DDN Failure Indication is standalone and is never
paired as an acknowledgement.

Known unsupported: Bearer Resource Command, indirect forwarding, Version Not
Supported Indication, Delete PDN Connection Set, Identification, Context, Detach
Notification, PGW Restart Notification. An accepted response is not bearer
activation, TFT installation or delivery.

Reference: `skills/protocol/gtpv2/SKILL.md`; tests:
`test_gtpv2.py` (79) and `test_gtpv2_dedicated_bearer.py` (67).

## EPS bearer and QoS

The corrected EBI domain is enforced across the EPC domain:

| Value | Domain | Identity qualification |
| --- | --- | --- |
| 0 | Unassigned | Never an assigned identity |
| 1–4 | Extended range | Requires applicable UE/MME capability evidence |
| 5–15 | Conventional | Assignable without further evidence |
| >15 or malformed | Invalid | Never an extended identity |

The session-identity and bearer-lifecycle producers publish 1–4 as
`ITEM_IDENTITY_EXTENDED_UNQUALIFIED`; without capability evidence they do not
establish a bearer association, closure candidate or generation. QoS evidence
is signaling only: QCI/ARP/GBR/MBR/AMBR values are not measured throughput, and
QCI equality never establishes bearer identity.

References: `skills/domain/epc-procedures/references/session-identity-bridge.md`,
`bearer-lifecycle.md`, `release-binding.md`, `dedicated-bearer-control.md`.

## Session and lifecycle evidence

Eight independently executable `epc-procedures` capabilities exist:

1. EPS Attach (`analyze_epc_attach.py`).
2. EPC session control (`analyze_epc_session.py`).
3. EPS default bearer (`analyze_epc_default_bearer.py`).
4. S1-U observation (`analyze_epc_s1u.py`).
5. Bearer lifecycle (`analyze_epc_bearer_lifecycle.py`).
6. Session identity bridge (`analyze_epc_session_identity.py`).
7. Release narrative (`analyze_epc_release_narrative.py`).
8. Evidence audit (`analyze_epc_evidence_audit.py`).

A ninth capability, `analyze_epc_idle_mobility.py`, publishes bounded Paging, DDN,
service-request, TAU, detach and access-release procedure records plus independent
lifecycle dimensions. It also publishes keyed temporary identity projection,
positive Paging-to-response association, service-recovery and access-recovery
procedure records, logical bearer continuity, recovered tunnel generation and
post-recovery packet observation when the accepted evidence chain is complete.
Additional producers: dedicated-bearer control, dedicated-bearer attribution,
dedicated-bearer timeline and the Attach/S6a joint companion. A procedure event is
not a persistent lifecycle state; release completion is not inferred from packet
absence; a reused TEID never merges generations without a proved release boundary.

## Mobility and idle mode

Implemented: Paging observations, DDN request/acknowledgement and standalone
Failure Indication, UE-triggered and network-triggered service-request evidence,
Tracking Area Update request/accept/complete/reject, Detach request/accept,
UE Context Release observations, release narrative, session identity and tunnel
replacement evidence. Independent dimensions cover EMM registration, ECM
connectivity, S1AP context, PDN connection, EPS bearer, access bearer, S1-U tunnel
generation and observed user-plane traffic.

Temporary identities are published only as keyed capture-scoped HMAC references.
The projection binds the identity type, capture SHA-256, allocation scope and
fixed-width identifier bytes. `KEY_UNAVAILABLE`, `PARTIAL_IDENTITY`,
`ALLOCATION_SCOPE_UNRESOLVED` and `CONFLICTING_IDENTITY` never produce an unkeyed
reference. A new GUTI or GUTI reallocation starts a new allocation epoch.

A positive relationship is published only when the evidence chain is complete:

- Paging response: one projected S-TMSI episode, one Initial UE Message with the
  same reference and a supported classic Service Request, compatible epoch and
  matching capture digest and GUMMEI on both frames. A matching short identity
  without MME Group ID is a candidate, not a proven response.
- Service and access recovery: an accepted Initial Context Setup pair on one
  capture, SCTP association and eNB UE S1AP ID, with every requested E-RAB
  observed as setup.
- Logical bearer continuity: an accepted session context, a qualified EBI 5-15
  and an accepted Modify Bearer after an access release.
- Recovered tunnel generation: a unique pre-release and post-recovery S1-U
  generation with different endpoint/TEID.
- Post-recovery packet: a GTP-U packet on the recovered generation.

A Paging, DDN or access-release observation still never independently proves UE
response, recovery, bearer deletion or delivery. DDN-to-Paging causation is never
published; shared control-plane context is not causal attribution. EBI, TAI, TEID
and timestamp proximity remain non-join keys. A positive recovery claim never
establishes end-to-end delivery, two-way audio or service success.

Not implemented: S1-based handover, X2-based handover, X2AP, Path Switch, inter-MME
context transfer, SGW relocation, inter-RAT and multi-epoch mobility, implicit
detach inference, and extended/control-plane service-request procedure semantics.
ECM-IDLE/ECM-CONNECTED and EMM state are not reconstructed as a global UE state;
missing X2AP/radio evidence remains explicit. Raw-wire positive recovery on a real
capture remains separately tracked acceptance evidence.

References: `skills/domain/epc-procedures/references/idle-mobility.md` and
`idle-mobility-playbooks.md`.

## GTP-U and user plane

Implemented: G-PDU, Echo, Error Indication, End Marker, Supported Extension
Headers Notification, PDU Session Container, extension-header chain, bounded
inner IP/L4 metadata, directed stream summaries, packet/byte counts and
`--user-plane-interface` labels including `s1u`.

Limits: a TEID is scoped by capture and directed outer endpoints; no packet
loss is inferred from sequence gaps; no delivery, forwarding or application
reachability verdict; no payload decoding; duplicate observations are only
candidates; End Marker presence does not prove tunnel retirement.

Reference: `skills/protocol/gtpu/SKILL.md`; tests: `test_gtpu.py` (69).

## CUPS and PFCP applicability

`skills/protocol/pfcp` is a bounded N4 producer for Heartbeat, Association
Setup, Session Establishment, Modification and Deletion, with PDR/FAR/QER/URR
rule groups, F-SEID/F-TEID, UE IP and QFI. It is generic PFCP/5GC-oriented.
No EPC CUPS-specific semantic profile, SGW-C/SGW-U or PGW-C/PGW-U role model,
or EPC CUPS applicability proof exists. EPC CUPS is therefore
`NOT_ESTABLISHED`, not implemented. Charging (Gy/Gz) is out of scope and not
expanded.

## Cross-protocol evidence integrity

The shared `scripts/ims_epc_correlation.py` publishes relationship-scoped
evidence with independent identity, ownership, compatibility, lifecycle,
observed outcome, causal attribution and interpretation dimensions. EPC-relevant
relationships include S1AP/NAS ownership, GTPv2-C session/bearer observations,
GTP-U tunnel generations, Rx/Gx compatibility and cross-layer policy/bearer
evidence. The semantic witness requires a business root, compatible entity
types and scopes, direction, capture identity domain, lifecycle, bilateral
provenance and no contradiction or transitive ownership promotion.

Current EPC domain links keep S11↔S5/S8 and Attach↔session association
`NOT_ESTABLISHED` without a reviewed bridge. A shared complete positive
synthetic witness exists in `tests/test_ims_epc_correlation.py`
(`SemanticWitnessTests._complete` and `test_complete_semantic_witness_is_valid`)
and now also rejects a capture-identity mismatch.

## Failure-boundary analysis

`skills/orchestration/epc-failure-boundary` selects per-subject boundaries from
explicit negative Domain deviations, orders by frame provenance and preserves
ambiguity/insufficiency. It never merges independent Attach, S11 and S5/S8
subjects and never asserts a global EPC boundary. Not covered: S1 Setup
rejection, paging, Service Request, TAU, S1/X2 mobility, GTP-U Error Indication
and unresolved tunnel ownership as first-class boundaries.

## Three operating modes

- Knowledge-only: supported by local references and routing for attach reject,
  EBI, GTP-U ownership, S6a results and failure boundaries. No capture or
  TShark required.
- Evidence-assisted: supported for accepted S1AP/NAS-EPS/GTPv2-C/GTP-U/
  Diameter/S6a artifacts and EPC domain JSON.
- Local-PCAP: supported through `scripts/corenet-analyze.py` and
  `scripts/epc-evidence-review.py`, with optional cross-layer and troubleshooting
  packs. Current real replay completed with `PARTIAL` outcomes and explicit
  missing evidence.

## Offline readiness

Local dependencies: Python standard library; TShark only for capture input;
an optional owner-only endpoint key for keyed identity. Clean export with no
Git metadata passes `validate-epc-procedures.py`,
`validate-epc-agent-evaluation.py` and `validate-sdp-rtp-transport.py`, and
runs `corenet-analyze.py --offline --with-media --review-pack
--troubleshooting-pack` under `unshare -n` against a real capture. Git is a
maintenance tool, not a runtime dependency.

## Real evidence

Available captures and current replay:

| Capture | Size | Current EPC replay |
| --- | ---: | --- |
| `volte_call.pcap` | 369437 | 69 S1AP, 48 NAS-EPS, 84 GTPv2-C/43 transactions; 3 Paging, 5 DDN/3 DDA, 3 extended service request + service reject, 9 access-release observations; 3 idle/mobility procedures and 28 relationships in the idle analysis |
| `volte_syntactical_error.pcapng` | 204396 | 59 S1AP, 41 NAS-EPS, 56 GTPv2-C/29 transactions; 1 DDN/1 DDA, 2 detach and 1 service-request observation, 7 access-release observations |
| `volte_8apr_100.pcap` | 7877489 | 89 S1AP, 41 NAS-EPS, 54 GTPv2-C/27 transactions; 16 TAU observations (8 accepted), 1 detach, 2 service-request, 1 DDN/1 DDA, 30 access-release observations |
| `registerissue.pcap` | 4691 | SIP-only; no EPC protocol evidence |

Real procedure observations are established: Paging (3), DDN request/acknowledgement
(7 requests, 5 acknowledgements), extended Service Request with Service Reject (3),
TAU (16) and Detach (3). No DDN Failure Indication was observed. No Paging-to-response
ownership, DDN-to-Paging causal attribution, access-bearer recovery, logical-bearer
continuity across idle, tunnel-generation replacement or post-recovery user-plane
delivery is established; those relationships stay `CANDIDATE` or `NOT_ESTABLISHED`.

No EPC-specific raw-wire Golden Capture case exists; the current Golden Capture
corpus is 5GC. EPC regression uses the accepted deterministic fixture formats, as
documented in `benchmarks/golden-captures/README.md`. No accepted real positive
bearer generation, qualified nonzero EBI, S11↔S5/S8 bridge or tunnel-to-user-plane
ownership was observed.

## Agent evaluation

The IMS Level A/B framework is reused. A six-scenario EPC pilot at
`tests/agent-evaluation/scenarios/epc-scenarios.json` covers Attach Reject,
Attach success without user-plane proof, Linked EBI versus assigned identity,
paging without Service Request, TEID reuse across generations and knowledge-only
troubleshooting without TShark. Each has a positive and negative structured
assessment under `tests/agent-evaluation/epc-assessments/`. Level B passes;
Level C human review and Level D actual offline model execution remain
`NOT_VERIFIED`.

## Scope boundaries and recommendation

The EPC baseline is implemented and synthetically verified for the bounded
protocol and procedure subsets above, but it is not a complete EPC
troubleshooting product. The material next gaps are paging/Service
Request/TAU/S1-X2 mobility evidence, a dedicated EPC troubleshooting workflow,
EPC performance knowledge, real positive bearer/tunnel/user-plane evidence and
EPC CUPS semantics. These are prioritized in the local roadmap.
