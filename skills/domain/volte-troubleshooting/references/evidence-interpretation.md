# Evidence Interpretation

## Dimensions that stay independent

1. Protocol outcome: observed success, observed negative, observed unresolved,
   missing answer, missing result, unknown result code.
2. Relationship ownership: the proof scope actually established (flow
   compatibility, procedure item, PDN context, bearer identity, bearer
   generation, access, tunnel, media, logical call).
3. Causal attribution: `NOT_ESTABLISHED` unless independently proven.
4. Operational interpretation: what the evidence supports and what it does not.

Never collapse these dimensions into a single verdict.

## Cross-layer claim witness

A capture-level claim is proven only by one semantic witness, not by a connected
component alone. The witness must have:

- a business root appropriate to the claim (an IMS logical call for an
  end-to-end claim, a policy rule for a policy claim);
- compatible entity types and direction for every required family;
- a compatible identity domain and capture identity;
- compatible lifecycle epochs;
- bilateral source and target provenance that resolves to accepted artifacts;
- no contradiction and no promoted transitive ownership.

Family presence anywhere in the capture is insufficient. A connected component
that joins unrelated entities, or a chain whose only link is a broad
compatibility edge, is not a witness.

Check:

- the witness component contains the required entities;
- every required family is satisfied by an established edge inside that
  component;
- singleton entity types are unique and a media stream has one owner;
- the edges are established, not candidate or ambiguous;
- provenance references resolve to accepted artifacts;
- the capture identity is the same;
- the lifecycle epochs are compatible.

If two calls each hold part of the chain, the claim is not proven even though
all families exist at capture level.

## Degraded evidence availability

A missing cross-layer artifact is an availability limitation, not a stop
condition. Available accepted registration, SIP, Cx/Dx, session, SDP, Rx, Gx,
bearer and RTP artifacts remain analyzable on their own. Report each family as
`AVAILABLE`, `NOT_REQUIRED`, `NOT_OBSERVED`, `ARTIFACT_MISSING`,
`PRODUCER_NOT_EXECUTED`, `PRODUCER_FAILED`, `INVALID_SOURCE`,
`UNSUPPORTED_SCHEMA` or `INSUFFICIENT_EVIDENCE`, and keep conclusions bounded to
the families that are actually available.

## Relationship scopes

| Scope | Proves | Does not prove |
| --- | --- | --- |
| Flow compatibility | Endpoint/protocol/direction compatibility | Policy context or ownership |
| Shared policy context | Equal explicit context reference | Ownership or causation |
| Policy ownership | Unique rule under shared context | Enforcement or delivery |
| Bearer procedure item | TFT correspondence to a rule epoch | Assigned EBI or generation |
| PDN context | Linked EBI of the PDN | The dedicated bearer identity |
| EPS bearer identity | Qualified Bearer Context EBI (5–15, or 1–4 with verified capability) | Global uniqueness or generation |
| EPS bearer generation | Accepted response plus F-TEID plus generation | Tunnel or delivery |
| Access bearer | Accepted attribution links | E-RAB establishment or NAS activation |
| Tunnel generation | Control-plane generation | User-plane delivery |
| Media observation | Inner-flow to RTP stream correspondence | Delivery, audio or call success |

## Result semantics

- 1xxx (for example 1001) is a multi-round authentication challenge.
- 2xxx is an observed success.
- 3006 is a redirect indication, not a rejection.
- Other 3xxx, 4xxx and 5xxx are observed negative results.
- A missing result is missing evidence, not a rejection.
- An unknown code retains its numeric value and is not mapped to a neighbour.

## Missing versus negative

| Observation | Classification |
| --- | --- |
| `ABORT_RESULT_NOT_OBSERVED` | Missing observation |
| Answer observed with no decisive result | Observed unresolved |
| Answer with cause 70 or 77 | Observed negative protocol outcome |
| No answer | Missing observation; not a local timeout |
| RTP absent at this vantage point | Missing media observation |

## Provenance

Nonempty frame lists are not enough. Every established edge must resolve its
source and target evidence references to accepted upstream artifacts. A
fabricated frame, an unrelated entity or a removed intermediate invalidates the
edge.

## Hypothesis format

Each hypothesis states: why it is plausible, which evidence supports it, which
evidence would contradict it, and which local check discriminates it. Do not
publish statistical probabilities that the capture cannot support.
