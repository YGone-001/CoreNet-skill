# IMS-EPC Cross-Layer Evidence Knowledge

This is the locally sufficient knowledge for the `ims-epc-correlation`
application producer and the review material that consumes it. It is written for
an offline Agent: every supported claim, proof dimension and counterexample is
available here or in the referenced Skill files without opening an external
source.

Normative references used while authoring this page:

- 3GPP TS 29.214 clause 5.3.8, Rx `Flow-Description` direction.
- 3GPP TS 29.212 clause 5.3.65, Gx `Flow-Direction`.
- 3GPP TS 29.213 clause 5.4, bearer binding by QCI and ARP.
- 3GPP TS 24.008 clause 10.5.6.12, traffic flow template.
- 3GPP TS 29.274 clause 7.2.3, Create Bearer Request Linked EBI.

These references are provenance for human verification. They are not runtime
dependencies.

## Identity scopes

The graph never collapses distinct identities into one "bearer" label.

| Scope | Identity | What it proves |
| --- | --- | --- |
| `BEARER_PROCEDURE_ITEM` | One request or response bearer item inside one GTPv2-C transaction | A rule instruction epoch corresponds to a procedure item by direction-compatible TFT flow matching |
| `PDN_CONTEXT` | The Linked EBI carried by the procedure transaction | The transaction names a PDN connection whose default bearer has that EBI; it does not name the dedicated bearer being requested |
| `EPS_BEARER_IDENTITY` | The Bearer Context EBI in a request item | A specific dedicated bearer identity is requested; EBI 0 is invalid and an absent/duplicate value is unresolved |
| `EPS_BEARER_GENERATION` | The accepted response plus the receiving S1-U F-TEID and the lifecycle generation | One accepted bearer instance exists for this capture; it does not prove a tunnel or delivery |
| `ACCESS_BEARER` | Accepted S1AP/NAS attribution links | The lower-layer producer associated a control procedure with an access context |
| `TUNNEL_GENERATION` | Accepted response F-TEID joined to a lifecycle generation | A control-plane generation is named; traffic presence is not required or implied |
| `MEDIA_OBSERVATION` | Decoder-proven inner UDP flow joined to a unique RTP source stream | The observed RTP stream belongs to the observed tunnel path in this capture |

`Linked EBI` is the default bearer of the PDN connection. The Bearer Context EBI
in a Create Bearer Request is the dedicated bearer being requested. Substituting
one for the other is an identity error. A transaction whose top-level EBI is 6
and whose request bearer item EBI is 0 produces a `PDN_CONTEXT` candidate and a
`NOT_OBSERVED` dedicated-bearer identity, never an established dedicated bearer.

The EPS bearer identity is a four-bit field: 0 means unassigned, 5-15 is the
conventional assignable range, and 1-4 is the fifteen-bearer extended range.
Values 1-4 are assignable only when the applicable UE and MME capability is
supported; the capability never creates a value above 15. An observed 1-4 value
without that capability evidence stays observed but unqualified, and is never
promoted to an established identity. A value above 15, or a malformed value, is
invalid and is never an extended identity.

EBI reuse across transactions is expected. Every identity relationship carries
`identity_scope = CAPTURE_LOCAL_TRANSACTION_AND_F_TEID`, and an EBI is never
treated as globally unique.

## Rx and Gx flow semantics

Rx `Flow-Description` direction is normative: `in` is uplink and `out` is
downlink. Gx `Flow-Direction` `DOWNLINK` applies to traffic to the UE and
`UPLINK` to traffic from the UE. The producer maps Rx `out` to Gx `DOWNLINK` and
Rx `in` to Gx `UPLINK`. It must never invert this mapping.

Three independent Rx-to-Gx relationships are published:

| Relationship | Established when | Never proves |
| --- | --- | --- |
| `RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY` | Capture/key domain compatible, both endpoint-reference pairs equal, protocol equal, bearer-relative direction compatible, and exactly one compatible Gx flow | Shared policy context, ownership or causation |
| `RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT` | The compatibility edge is established and both flows carry an equal non-empty capture-local `policy_context_reference` | Policy ownership or PCRF decision |
| `RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP` | The shared-context edge is established and exactly one Gx rule installed at the flow's frame owns it | Rule enforcement, bearer establishment or media delivery |

Endpoint-pair equality alone is not policy context. Two flows that describe the
same UDP tuple may have been installed by different rule epochs or different
sessions. Without an explicit shared context reference the context relation stays
`CANDIDATE` with reason `NO_SHARED_POLICY_CONTEXT_BRIDGE`.

## Rule-to-bearer semantics

`PCC_RULE_TO_BEARER_PROCEDURE_ITEM` is established by direction-compatible TFT
packet-filter correspondence with a Gx rule flow. QoS equality is supporting
evidence only. The relationship never proves dedicated-bearer identity, bearer
acceptance, generation, enforcement or user-plane delivery.

The other three scopes are evaluated independently:

- `PCC_RULE_TO_PDN_CONTEXT` is `CANDIDATE` when a Linked EBI is observed, because
  the default-bearer context of that EBI is not proven by the bearer procedure
  alone.
- `PCC_RULE_TO_EPS_BEARER_IDENTITY` establishes only when a qualified Bearer
  Context EBI is present and the procedure item is established. Qualification
  means 5-15, or 1-4 with verified UE/MME capability.
- `PCC_RULE_TO_EPS_BEARER_GENERATION` additionally requires an accepted
  transaction, a RESPONSE-side interface-1 F-TEID and a matching lifecycle
  generation.

One rule never implies one bearer, and a rule removal instruction is never
confirmed resource release.

## Missing evidence versus negative outcome

The producer classifies observed procedure outcomes before assigning a
diagnostic boundary:

| Classification | Meaning | Typical evidence |
| --- | --- | --- |
| `OBSERVED_NEGATIVE_OUTCOME` | The procedure was observed and reported failure | SIP 4xx/5xx/6xx, Diameter 3xxx-5xxx except 3006, a non-zero GTPv2-C cause |
| `OBSERVED_REDIRECT_INDICATION` | The answer asks the peer to retry at another agent | Diameter 3006 |
| `OBSERVED_CHALLENGE_OUTCOME` | A multi-round authentication challenge was observed | Diameter 1001 |
| `OBSERVED_UNKNOWN_RESULT_CODE` | A numeric result has no reviewed range mapping | an unlisted code |
| `OBSERVED_UNRESOLVED_OUTCOME` | A message exists but its final result is not decisive | `CONTROL_OUTCOME_UNRESOLVED` without an observed cause |
| `MISSING_OBSERVATION` | The expected evidence was not observed | `ABORT_RESULT_NOT_OBSERVED`, `REQUEST_WITHOUT_OBSERVED_ANSWER`, result status `MISSING` |
| `OBSERVED_SUCCESS` | A positive result was observed | Diameter 2xxx, `CONTROL_ACCEPTED_OBSERVED` |

An abort whose result was not captured is missing evidence, not a negative
outcome. A rejection with a cause is a negative outcome, not a protocol
violation. Absence of a response is never a locally inferred timeout.

## Bilateral source provenance

An `ESTABLISHED` relationship must carry at least one source frame and at least
one target frame. The producer keeps `source_frames`, `target_frames` and their
union `supporting_frames` separately, plus source and target evidence
references. If one side lacks a frame, the relationship is downgraded to
`INSUFFICIENT_EVIDENCE` with reason
`BILATERAL_SOURCE_FRAME_PROVENANCE_INCOMPLETE`. A one-sided frame is never
presented as a proven two-sided association.

Nonempty frames are necessary but not sufficient. Every evidence reference must
resolve to an accepted upstream artifact or to an accepted entity. A fabricated
frame, an unresolved reference, a reference from another capture or a reference
whose artifact was removed invalidates the edge. The producer publishes
`provenance_resolution` on every relationship and a capture-level resolution
summary. An established relationship with an unresolved reference is downgraded
to `INSUFFICIENT_EVIDENCE` with reason `PROVENANCE_REFERENCE_UNRESOLVED`.

## Claim-aware traversal

A graph traversal consumes only the proof status of its edges. It never promotes
a weaker edge by proximity or transitivity.

- A rule-scoped chain claims `POLICY_TO_BEARER_PROCEDURE_EVIDENCE` and requires
  only `PCC_RULE_TO_BEARER_PROCEDURE_ITEM`.
- A capture-level chain claims
  `IMS_MEDIA_OWNS_ESTABLISHED_DEDICATED_BEARER_AND_RTP` and requires every media,
  policy, identity, generation and tunnel family.
- `claim_status` is `PROVEN` only when every required family has an established
  edge. `PARTIAL` means some required evidence is established and some is
  candidate, ambiguous, missing or insufficient. `INSUFFICIENT` means no
  required edge is established.
- `evidence_completeness` is `COMPLETE_FOR_CLAIM`, `PARTIAL` or `INSUFFICIENT`.
  It is always scoped to the claim, never to the whole capture.

A flow-compatibility edge followed by a candidate policy-context edge remains
partially established. It never becomes policy ownership.

A claim is proven only through one connected witness component. Family presence
anywhere in a capture is insufficient. Two calls may each hold part of the chain;
the capture-level claim remains `PARTIAL` or `INSUFFICIENT` because no connected
component covers every required family. The chain publishes
`witness_status` (`CONNECTED_COMPLETE`, `DISCONNECTED_PARTIAL`,
`NO_ESTABLISHED_WITNESS`), the witness component entities and edges, and the
missing families. A bearer item is connected to its procedure transaction only
through an explicit entity bridge.

## Tunnel generation to RTP

A positive `GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM` relationship requires all of:

1. a generation-scoped S1-U observation accepted by the lifecycle producer;
2. a matching GTP-U stream by outer endpoint pair and TEID;
3. at least one decoder-proven inner UDP flow with keyed source and destination
   endpoint references;
4. a unique accepted RTP source stream whose endpoint-reference pair equals the
   inner flow pair;
5. compatible observation windows; and
6. a compatible capture and key domain.

It still never proves RTP delivery, two-way audio, MOS or call success. UDP
presence, a QCI 1 bearer, a port range or an S1-U stream name is never enough.
When no inner flow is decoded, the relationship is `NOT_OBSERVED` with reason
`DECODER_PROVEN_INNER_FLOW_NOT_OBSERVED`; RTP observed outside the proven tunnel
is `NOT_OBSERVED` with reason `RTP_OUTSIDE_PROVEN_TUNNEL`.

## Required offline explanations

An offline Agent must be able to answer the following from local material.

1. **Why Linked EBI is not the assigned dedicated bearer EBI.** The Linked EBI
   names the PDN connection's default bearer; the Bearer Context EBI names the
   dedicated bearer being requested. See "Identity scopes".
2. **Why AAA 2001 does not establish media delivery.** A Diameter 2xxx is an
   observed authorization response. It does not prove bearer establishment, an
   RTP packet, two-way audio or call success.
3. **Why a successful RAA does not independently prove PCC enforcement.** Gx
   rule installation is policy evidence. Enforcement requires independent
   user-plane and bearer evidence, which the rule instruction does not provide.
4. **Missing response versus observed negative response.** See "Missing evidence
   versus negative outcome": an unobserved abort result is missing evidence; a
   cause-bearing rejection is an observed negative outcome.
5. **Why endpoint equality is insufficient for policy-context ownership.**
   Endpoint equality establishes flow compatibility only. Ownership additionally
   requires an explicit shared context and a unique rule. See "Rx and Gx flow
   semantics".
6. **Interpreting a VoLTE bearer-procedure rejection without fabricating call
   ownership.** Report the observed rejection, its cause code and its frames;
   report rule-to-procedure-item correspondence if present; keep bearer
   identity, generation, policy ownership and media ownership at their actual
   status; do not assign the call to a bearer without an accepted association.
7. **Evidence needed to associate a tunnel generation with RTP.** See "Tunnel
   generation to RTP": generation-scoped S1-U observation, matching GTP-U stream,
   decoder-proven inner UDP flow, unique accepted RTP stream, compatible window
   and compatible key domain.

## Privacy

Published graph output contains capture-scoped keyed endpoint references,
capture-scoped rule references and capture ordinals. It never contains raw IP
addresses, raw UDP tuples, raw Flow-Description values, raw rule names, raw
Session-Id values, subscriber identities or key material. The capture SHA-256 is
the identity domain; cross-capture linkage is prohibited. Keyed projections
require a 32-byte owner-only key. Without it, keyed identity status is
`UNAVAILABLE`; an unkeyed digest is never presented as an equivalent published
identity.
