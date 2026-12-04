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

Local-review status: the exact clause text was **not** opened in this repository
revision. The explanations here are bounded by the reviewed decoder value tables
(`tshark -G fields`, `tshark -G values`) and the accepted protocol contracts.
Treat the clause references above as citations for human verification, not as a
claim that every clause was read line by line. Where the local knowledge is
insufficient, the capability reports `INSUFFICIENT_EVIDENCE` instead of inventing
protocol behaviour.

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

## Temporary identities

S-TMSI = MME code + M-TMSI; GUTI adds the PLMN and MME group identity. A partial
identity (for example M-TMSI alone) is not a complete subscriber identity.
Temporary identity reuse across lifecycle epochs must stay distinct, and identity
equality never proves business ownership. This repository publishes no raw IMSI,
GUTI, S-TMSI or M-TMSI and no HMAC key.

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
