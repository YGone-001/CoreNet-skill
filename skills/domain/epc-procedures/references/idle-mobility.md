# EPC Idle-Mode, Service Recovery and Mobility Knowledge

This reference is self-contained for an offline Agent. It explains the supported
EPC procedures, their evidence, their lifecycle boundaries and their
counterexamples without requiring an external specification.

## Normative provenance and local-review limitation

Citation anchors:

- 3GPP TS 23.401: EMM/ECM state context, UE-triggered and network-triggered
  Service Request, S1 Release, Tracking Area Update, Detach.
- 3GPP TS 24.301: Service Request encoding and Service Reject, TAU
  Request/Accept/Complete/Reject, Detach Request/Accept, EMM causes.
- 3GPP TS 24.007 and TS 24.008: EPS bearer identity and TFT encoding.
- 3GPP TS 36.413: Paging, Initial UE Message, Initial Context Setup, UE Context
  Release.
- 3GPP TS 29.274: Downlink Data Notification, DDN Acknowledgement, DDN Failure
  Indication, Release Access Bearers, Modify Bearer.
- 3GPP TS 29.281: GTP-U tunnel identity, End Marker and Error Indication.
- 3GPP TS 33.401: NAS security protection.
- 3GPP TS 23.003: temporary identity structure.

Local-review status: `MATERIAL_NORMATIVE_CLAUSES_REVIEWED = PARTIAL`. The
identity rule below is based on the text of [3GPP TS 23.003 V18.7.0, Release 18,
§2.8.1, p. 27](https://www.etsi.org/deliver/etsi_ts/123000_123099/123003/18.07.00_60/ts_123003v180700p.pdf#page=28).
The link identifies the developer review source; no online lookup is required.
Other clause references are citation-only. Decoder tables and accepted protocol
contracts are not a substitute for reviewing those clauses.

- GUTI combines the allocating MME identifier (GUMMEI: PLMN, MME Group ID
  and MME Code) with the M-TMSI assigned within that MME.
- S-TMSI contains only the MME Code and M-TMSI. Code uniqueness applies within
  an MME pool area and across overlapping pool areas, not across an entire PLMN.
  Separate pools can therefore produce the same short identity.
- **Local evidence policy**, not a requirement to transmit extra Paging fields:
  require matching GUMMEI components on both observations. Do not infer a group
  from a TAI, SCTP association, capture order or the absence of other candidates.

| Topic | Normative anchor | Local status |
| --- | --- | --- |
| GUTI / S-TMSI / M-TMSI composition | TS 23.003 §2.8.1 | Text reviewed for identity composition |
| MME code and MME group applicability | TS 23.003 §2.8.1, TS 36.413 | Pool uniqueness reviewed; S1AP citation only |
| Classic Service Request security header | TS 24.301 | Citation only; decoder value table verified |
| Service Reject | TS 24.301 | Citation only; decoder value table verified |
| TAU Accept / Complete conditionality | TS 24.301 | Citation only; reviewed completion rule |
| Detach type and acknowledgement | TS 24.301 | Citation only |
| DDN / DDA / DDN Failure Indication | TS 29.274 | Citation only; message types verified |
| Release Access Bearers and Modify Bearer | TS 29.274 | Citation only |
| Initial Context Setup and E-RAB outcomes | TS 36.413 | Citation only; item semantics from the decoder tree |
| S1-U TEID generation and End Marker | TS 29.281 | Citation only |

These anchors qualify the local interpretation; they are not a substitute for
opening the clauses before a normative amendment.

## EMM and ECM are different state contexts

- EMM describes NAS registration and mobility management (registered,
  deregistered, tracking-area update in progress).
- ECM describes the NAS signaling connection (connected or idle).
- A UE Context Release moves the access-side context and the ECM connection; it
  does not by itself change EMM registration.
- A Paging procedure is triggered because the UE is assumed reachable in
  ECM-IDLE; observing Paging proves neither ECM state nor UE reachability.

## S1 Release and access-bearer release

An S1 Release releases the S1-MME UE-associated signaling connection and the
S1-U access bearers. The logical EPS bearer and the PDN connection are retained;
the S5/S8 tunnel is not automatically closed. A later Service Request
re-establishes the access context, and a Modify Bearer procedure may update the
S1-U tunnel endpoint.

Rules:

- A UE Context Release Complete is access-side evidence only.
- Release Access Bearers releases access bearers; it does not prove S5/S8
  session closure.
- Packet absence after a release is not proof of bearer or tunnel retirement.

## Downlink Data Notification (DDN)

When downlink data arrives for an idle UE, the SGW sends a Downlink Data
Notification to the MME. The MME acknowledges it and pages the UE. The DDN
Acknowledgement means the MME accepted the notification; it does not prove that
paging was transmitted, that the UE responded, that a Service Request succeeded,
that the access bearer was restored or that the downlink packet was delivered.

A DDN Failure Indication (message type 70) is a distinct message with its own
Cause. It is not an acknowledgement and must not be paired with a request by
timestamp or by an assumed sequence relationship. Typical Causes include
`UE not responding` (87), `Unable to page UE` (90) and `User authentication
failed` (92). Message type 70 is not Cause 70 (`Mandatory IE missing`).

## Paging

Paging is sent by the MME to one or more eNodeBs. It carries a paging identity
(S-TMSI or IMSI), a UE Identity Index Value, a CN domain, a TAI list and optional
Paging DRX / priority / cause.

Rules:

- Paging creates no UE-associated S1AP context and has no direct success
  response.
- The UE Identity Index Value is a paging index, not a subscriber identity.
- Repeated Paging messages may be retransmissions, multiple eNodeB targets or
  separate attempts; they are never merged.
- A later Initial UE Message or Service Request is not automatically the response
  to a specific observed Paging.
- No captured Service Request after Paging is not proof that the UE failed to
  respond.
- A keyed, capture-scoped S-TMSI projection may associate one Paging episode with
  one Initial UE Message that carries a supported classic Service Request. The
  association requires exactly one Paging episode and one response for the
  projected reference, a compatible allocation epoch, matching capture digests
  and matching PLMN, MME Code and MME Group ID on both frames. This establishes
  the response association only; it never proves why the network paged the UE.
- `COMPLETE` describes the short identity bytes, **not** allocator uniqueness.
  A matching projection with an unobserved group is `CANDIDATE`. Invalid or
  conflicting allocator evidence is `NOT_ESTABLISHED`. Multiple matching
  episodes or supported responses remain `AMBIGUOUS`. None of these states proves
  that the UE failed to respond.
  The current S1AP extractor does not supply the group from the short identity;
  the fully scoped positive witness uses synthetic normalized inputs. Access
  recovery can still be independently established.

## UE-triggered Service Request

The UE sends a Service Request to move from ECM-IDLE to ECM-CONNECTED, for
signaling, data or mobile-terminated services. The classic EPS Service Request
uses the dedicated security header type 12 and does not carry an ordinary EMM
message type. There is no generic Service Accept message in the classic
procedure; the procedure completes through access-context establishment.

Rules:

- A Service Request observation is not proof of access-bearer or user-plane
  recovery.
- Extended service request and control-plane (CIoT) service request variants have
  their own semantics; this bounded capability publishes their identity only.
- A Service Reject is an explicit negative NAS outcome; it is not a protocol
  violation and not a network-function root cause.

## Network-triggered Service Request

The network-triggered path is a relationship, not a mandatory universal wire
sequence:

```text
DDN → DDN Acknowledgement → Paging → Service Request
    → access-context recovery → bearer/tunnel update → user-plane observation
```

Alternative paths are normal: Paging without observed DDN, DDN without observed
Paging, Paging without observed Service Request, UE-triggered Service Request
without Paging, signaling-only recovery, or a capture that begins or ends
mid-procedure.

Rules:

- Do not join DDN to Paging using EBI alone.
- Do not join Paging to Service Request using TAI alone.
- Do not infer causal DDN-to-Paging attribution merely because both occurred for
  the same UE.
- Temporal compatibility, shared UE context, shared session context, procedure
  association and causal attribution are five different claims.

## Tracking Area Update (TAU)

TAU updates the UE's registration area. The request carries an EPS update type
(TA updating, combined TA/LA, periodic updating) and an Active Flag. The Accept
may carry a new GUTI and an EPS update result. A TAU Complete is required when the
network allocates a new temporary identity; it is not required otherwise.

Rules:

- TAU is not modelled as occurring only in ECM-IDLE.
- The Active Flag is a request for user-plane establishment, not proof that
  resources are already established.
- A TAU request alone never establishes success.
- A missing TAU Complete is not a failure outside the required case.
- Old and new UE contexts are not merged just because they share a TAI.
- Inter-MME context transfer, SGW relocation and inter-RAT mobility are outside
  the supported scope.

## Detach

A Detach Request can be UE-initiated (uplink) or network-initiated (downlink).
It carries a detach type (EPS, IMSI, combined EPS/IMSI) and a switch-off
indication when applicable. Detach Accept is not required in every variant.

Rules:

- A Detach Request does not automatically establish deletion of every session and
  bearer.
- Implicit detach is never inferred from silence, traffic absence or capture end.
- NAS deregistration, S1AP context release, Release Access Bearers, dedicated
  bearer release, PDN/session deletion and GTP-U tunnel retirement are separate
  observations.

## Logical bearer versus access bearer versus tunnel generation

- Logical EPS bearer: the policy/QoS context retained across idle periods.
- Access bearer: the E-RAB over the radio and S1-U for the current access
  context.
- S1-U tunnel generation: one endpoint/TEID generation for a receiving role.

A new S1-U TEID does not imply a new PDN connection, and a retained TEID does not
prove a retained tunnel. Tunnel retirement requires a proved lifecycle boundary,
never packet absence. End Marker alone is not universal proof of retirement.

## Positive recovery evidence chain

A positive claim is possible when the evidence is bounded. The supported chain is:

```text
projected S-TMSI Paging episode
  -> Initial UE Message with the same projected reference and matching GUMMEI scope
  -> classic Service Request on the same frame
  -> Initial Context Setup request/response on the same eNB UE S1AP ID
  -> accepted session context and qualified EPS bearer identity
  -> accepted Modify Bearer after an access release
  -> replaced S1-U generation
  -> optional GTP-U packet on the recovered generation
```

Each arrow is a separate claim:

| Claim | Minimum evidence | Does not prove |
| --- | --- | --- |
| Paging response association | unique projection and supported classic response, matching capture digest and GUMMEI, compatible epoch, bilateral frames | why the network paged |
| Service/access recovery | Initial Context Setup pair, every requested E-RAB observed as setup | user-plane delivery, service success |
| Logical bearer continuity | accepted session context, qualified EBI 5-15, accepted bearer update after release | policy enforcement or delivery |
| Recovered tunnel generation | pre-release and post-recovery S1-U generations with different endpoint/TEID | packets reached the UE |
| Post-recovery packet observation | GTP-U packet on the recovered TEID/endpoint after the update | two-way audio, end-to-end success |

EBI 1-4 is the extended domain and requires applicable UE/MME capability
evidence; without it, an extended EBI is never a qualified bearer identity.
Absence of a Delete Session or Delete Bearer message is supporting evidence, not
the positive basis for continuity. A DDN sharing a control-plane context with a
session is not proof that the DDN caused a subsequent Paging.

## Temporary identities

S-TMSI = MME code + M-TMSI; GUTI adds the PLMN and MME group identity. A partial
identity (for example M-TMSI alone) is not a complete subscriber identity.
Temporary identity reuse across lifecycle epochs must stay distinct, and identity
equality never proves business ownership. This repository publishes no raw IMSI,
GUTI, S-TMSI or M-TMSI and no HMAC key.

A supported projection binds the identity type, the capture SHA-256, the
allocation scope and fixed-width identifier bytes through a keyed HMAC-SHA-256
(canonicalization `corenet-epc-temporary-identity:v1`). Published states are
`PROJECTED`, `PARTIAL_IDENTITY`, `NOT_OBSERVED`, `KEY_UNAVAILABLE`,
`UNSUPPORTED_FIELD`, `INVALID_ENCODING`, `CONFLICTING_IDENTITY` and
`ALLOCATION_SCOPE_UNRESOLVED`. A partial identity, a missing key or a missing
capture identity never produces an unkeyed reference. Equality of projected
references establishes a compatible identity value only; it is not a persistent
subscriber identity and never crosses captures. A new GUTI or a GUTI reallocation
starts a new allocation epoch, so a Paging before it and a response after it must
not be merged.

## Capture visibility and honest absence

A capture may begin or end mid-procedure, may observe only one interface, or may
miss a node. A missing observation is reported as `NOT_OBSERVED` or
`INSUFFICIENT_EVIDENCE`, never as a fabricated failure. Empty or unrelated
evidence must not be converted into an empty success.

## Local diagnostic actions (read-only)

The following local checks are safe and read-only; they require no production
change. Confirm actual process and service names locally before use.

- `ip -br addr`, `ip route`, `ip -6 route`, `ip -s link` — interface and route
  state for S1-MME, S11 and S1-U paths.
- `ss -anp`, `ss -uanp` — listening and established SCTP/UDP sockets, including
  GTP-C port 2123 and GTP-U port 2152.
- `ps -eo pid,comm,args` — running EPC processes; discover actual names.
- `systemctl status SERVICE --no-pager` — service state (read-only).
- `journalctl -u SERVICE --since TIME --no-pager` — service logs (read-only).
- `tshark -v`, `tshark -G fields` — decoder version and field availability.
- `tshark -r CAPTURE -Y "s1ap || nas-eps || gtpv2"` — inspect the relevant
  protocols in a user-authorized capture.
- `tcpdump -D` — available capture interfaces (discovery only; no capture is
  started without explicit authorization).

Never restart services, change timers, modify subscribers, change routes or
firewall rules, or generate traffic without explicit authorization. Default
troubleshooting is read-only.

Command qualification:

| Command | Purpose | Dependency | Privilege | Output | Discriminates | Privacy / side effects | Platform |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ss -uanp` | Find local GTP-C/GTP-U sockets | iproute2 | often root for process names | socket list | absence of a listener vs upstream failure | process names visible | Linux |
| `ip -s link` | Check interface error/drop counters | iproute2 | read-only | counters | local link loss vs signaling | none | Linux |
| `tshark -G fields` | Verify decoder field availability | TShark | read-only | field list | extraction capability gap | none | Any |
| `tshark -r CAP -Y "gtpv2"` | Inspect DDN/Modify Bearer frames | TShark | read-only | decoded frames | control-plane observation | capture content stays local | Any |
| `journalctl -u SERVICE` | Read service logs | systemd | may need group/root | log lines | local service errors | logs may contain identifiers; do not upload | Linux |
| `tcpdump -D` | List capture interfaces | tcpdump | may need root | interface list | capture feasibility | discovery only; no capture started | Linux |

A command that was not run is reported as not run. Its output is evidence only
for what it actually shows; no single command establishes service recovery.
