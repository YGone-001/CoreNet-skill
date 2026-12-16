# EPC Idle-Mode and Recovery Troubleshooting Playbooks

Every playbook works in knowledge-only mode: no PCAP, no TShark and no network
access are required. When evidence is available, separate user-reported symptoms,
verified observations, established relationships, candidate relationships,
missing evidence and unsupported conclusions. Default actions are read-only.

## Scenario A — UE attaches but cannot receive downlink after idle

Expected behaviour: downlink data arrives at the SGW, the SGW sends a DDN to the
MME, the MME pages the UE, the UE sends a Service Request, and the access bearer
and S1-U tunnel are re-established.

Checks in order:

1. Was an access-context release observed? (S1AP UE Context Release)
2. Is the SGW downlink user-plane context retained? (accepted lifecycle artifact)
3. Was a DDN request observed, and was it acknowledged?
4. Was Paging observed for the expected TAI and paging identity?
5. Was a Service Request observed after the Paging?
6. Was access-context recovery observed?
7. Was a Modify Bearer observed with a scoped F-TEID?
8. Was S1-U traffic observed in the expected direction?
9. Does the capture cover both the SGW and the MME, or only one side?

Do not conclude a specific node failure from one missing observation. A DDN
acknowledgement alone does not prove recovery.

## Scenario B — DDN receives a negative acknowledgement

Interpret the observed Cause and its scope:

- `UE not responding` (87): the network reports no UE response. This does not
  prove a radio-layer defect.
- `Unable to page UE` (90): the network reports a paging problem.
- `User authentication failed` (92): a security-related cause.
- An unreviewed Cause value keeps its numeric code and no invented name.

Identify the MME and SGW evidence for the same transaction and capture. A
negative acknowledgement is a network-reported outcome; do not infer the internal
cause without sufficient evidence.

## Scenario C — Paging is observed but no Service Request is captured

Check the paging identity, TAI and serving-area context, repeated paging attempts,
the capture location, the available UE identity, any available access-network
observation and any explicit failure indication (for example a DDN Failure
Indication).

Do not conclude that the UE is unreachable solely from capture absence. Paging may
target an eNodeB outside the capture, the response may use another interface, or
the capture may end before the response.

## Scenario D — Service Request is rejected

Check the EMM Cause, the UE context, NAS protection state, registration state,
security evidence and session/bearer context.

A Service Reject is an explicit negative NAS outcome, not a protocol violation. A
generic rejection does not by itself prove a subscriber-database failure.

## Scenario E — Service Request progresses but data remains unavailable

Check access-context establishment, E-RAB recovery, the Modify Bearer result, the
scoped F-TEID, the tunnel generation and GTP-U direction/observation.

A successful Service Request does not prove user-plane delivery. A retained
logical bearer with a changed S1-U generation is a different claim from a bearer
replacement.

## Scenario F — UE performs repeated TAU

Check the update type (periodic versus mobility-triggered), the TAI list,
temporary identity changes, applicable timers, rejection and retry behaviour, and
capture visibility.

Do not identify a timer as the root cause solely from an observed interval.
Periodic TAU with no rejection may be normal.

## Scenario G — UE Context Release appears to remove all bearers

Distinguish:

- access context: released by UE Context Release;
- logical EPS bearer: retained unless a bearer procedure changes it;
- PDN connection: retained unless a session procedure deletes it;
- S1-U tunnel generation: may change on the next access establishment.

An access-context release is not bearer deletion and not PDN deletion.

## Scenario H — Detach observed but a session remains

Check the detach direction and type, the applicable acknowledgement, the
session-deletion procedures and lifecycle ownership, and the capture boundaries.

A UE-initiated detach does not automatically prove that every session and bearer
was deleted. A missing Detach Accept is not a failure in every variant.

## Scenario I — Data becomes one-way after recovery

Check uplink and downlink tunnel scope, the receiving endpoint, the F-TEID, the
generation replacement, routing/forwarding hypotheses and observation vantage
points.

One directional GTP-U stream does not prove two-way delivery. A new TEID does not
by itself prove a new PDN connection, and a retained TEID does not prove a
retained tunnel.

## Scenario J — Service Request or TAU has protected NAS evidence

What is observable without decryption: security header type, protection state,
message identity when the decoder exposes it, direction, source frames and any
explicit rejection or Cause that is not ciphered.

What is not observable: ciphered inner content, authentication material and key
material. Additional authorized local evidence could resolve the uncertainty, for
example an unencrypted control-plane artifact for the same capture, a reviewed
S1AP cause, or an operator-provided message trace. Never decrypt or bypass NAS
security.

## Scenario K — Confirm a supported positive recovery

Use this playbook when the analysis publishes established evidence, and verify
each claim independently:

1. Identity: the Paging and the Initial UE Message carry the same keyed,
   capture-scoped S-TMSI reference inside one allocation epoch. Check the
   capture digest, PLMN, MME Code and MME Group ID on both frames. A common
   short identity without group evidence is a candidate only; request scoped
   allocator evidence, not a guessed group. A missing key, conflicting scope,
   partial identity or reallocation boundary prevents a positive association.
2. Response: the Initial UE Message frame carries a supported classic Service
   Request, and exactly one Paging episode and one response exist for the
   reference.
3. Access recovery: an Initial Context Setup request/response pair shares the
   capture, SCTP association and eNB UE S1AP ID, and every requested E-RAB is
   observed as setup.
4. Continuity: an accepted session context publishes a conventional EBI 5-15 and
   an accepted Modify Bearer follows an access release without an intervening
   session/bearer deletion.
5. Tunnel: a unique pre-release S1-U generation and a unique post-recovery
   generation differ in endpoint or TEID.
6. Packet: a GTP-U packet is observed on the recovered TEID and endpoint after
   the update.

Even when all six hold, the conclusion is "access and tunnel recovery observed",
never "the service works", "two-way audio" or "root cause resolved". The report
must still list what remains unproven.

## Scenario L — Identity projection is unavailable

When the protocol events report `KEY_UNAVAILABLE`, `PARTIAL_IDENTITY`,
`ALLOCATION_SCOPE_UNRESOLVED` or `CONFLICTING_IDENTITY`:

- do not compare raw temporary identities and do not compute an unkeyed digest;
- keep Paging, DDN and Service Request as separate observations;
- report the missing key, capture identity or allocation scope explicitly;
- use a local authorized key and the same capture SHA-256 to obtain a projection;
- never bridge identities across captures or across an observed GUTI
  reallocation.

A partial identity is evidence about an observed value, not a subscriber
identity. If a conclusion depends on identity ownership, report
`INSUFFICIENT_EVIDENCE` rather than assuming it.

## Cross-scenario rules

- A network-reported cause is preserved separately from independently verified UE
  behaviour.
- A missing observation is not a timeout and not a failure.
- Do not merge unrelated UE, PDN or recovery episodes into one global failure
  boundary.
- Do not report a confirmed root cause merely because one negative response is
  earliest in the capture.
- Remediation is conditional until the cause is supported; no production change is
  implied by this analysis.
