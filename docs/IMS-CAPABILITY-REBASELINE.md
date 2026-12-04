# IMS Capability Rebaseline

This document records the actual IMS capability of the delivered repository. It
separates implemented capability from operationally proven capability and does
not use completeness percentages. Planned work is not presented as implemented.

## Qualification dimensions

| Dimension | Meaning |
| --- | --- |
| Knowledge | Reviewed local references sufficient for an offline Agent |
| Implementation | Executable producer, workflow or orchestration present |
| Synthetic tests | Deterministic local tests pass |
| Historical real | Previously accepted real-capture evidence |
| Current real | Replay at the delivered revision with the pinned local captures |
| Offline tools | Local execution without a mandatory remote dependency |
| Actual Agent | Genuine offline model-driven execution |

## Capability matrix

| Capability | Knowledge | Implementation | Synthetic tests | Historical real | Current real | Offline tools | Actual Agent |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SIP | Reviewed local references | `sip` Protocol Skill; IMS session adapter | Pass | Accepted | Observed in all four available captures | Yes | `NOT_VERIFIED` |
| Registration | Reviewed local references | `ims-registration` Domain Skill | Pass | Accepted | Observed in all four available captures | Yes | `NOT_VERIFIED` |
| Cx/Dx | Reviewed local references | `diameter-ims` Cx/Dx producer | Pass | Accepted | Diameter observed; Cx/Dx association not established | Yes | `NOT_VERIFIED` |
| IMS Session | Reviewed local references | `ims-session` Domain Skill | Pass | Accepted | Complete in two captures; insufficient in two | Yes | `NOT_VERIFIED` |
| SDP | Reviewed local references | `sdp-rtp` Protocol Skill; media signaling | Pass | Accepted | Observed in two captures; not observed in two | Yes | `NOT_VERIFIED` |
| RTP/RTCP | Reviewed local references | `rtp-stream` and RTP/RTCP producers | Pass | Accepted | No RTP or RTCP packets in the four available captures | Yes | `NOT_VERIFIED` |
| IMS Media | Reviewed local references | IMS media-signaling and media-session composition | Pass | Partial | SDP-only; no RTP observation | Yes | `NOT_VERIFIED` |
| Rx | Reviewed local references | `diameter-ims-rx` Protocol Skill | Pass | Accepted | Observed in three captures | Yes | `NOT_VERIFIED` |
| Gx | Reviewed local references | `diameter-gx` Protocol Skill | Pass | Accepted | Rules and flows observed in two captures | Yes | `NOT_VERIFIED` |
| Dedicated Bearer | Reviewed local references | EPC dedicated-bearer control, attribution and lifecycle | Pass | Accepted | Rejected or unresolved procedures only | Yes | `NOT_VERIFIED` |
| Cross-layer Evidence | Reviewed local references | `ims-epc-correlation` producer with semantic witness | Pass | Accepted | Policy procedure witnesses; no end-to-end witness | Yes | `NOT_VERIFIED` |
| VoLTE Troubleshooting | Reviewed local references | Skill, context builder, review pack, evaluation corpus | Pass | Accepted | Four captures reviewed; six to ten findings each | Yes | `NOT_VERIFIED` |

## Capability notes

### SIP and IMS Session

The SIP Protocol Skill owns transaction and Dialog evidence. A 2xx INVITE and a
confirmed Dialog are signaling evidence; they never prove audio, RTP delivery or
call success. A CANCEL with its own 200 and an INVITE 487 is normal termination
processing. Forked branches keep independent outcomes.

The available captures show SIP in all four samples. `volte_call.pcap` and
`volte_syntactical_error.pcapng` produce complete IMS session attempts;
`registerissue.pcap` and `volte_8apr_100.pcap` remain insufficient.

### Registration and Cx/Dx

Registration and Cx/Dx are independent inventories. A 401 or 407 is a challenge,
not an authentication failure. A challenge-to-retry association requires a later
authorized request, compatible identity and capture-local ordering.

`registerissue.pcap` contains one registration attempt with one negative
response, no observed challenge and `RETRY_WITHOUT_OBSERVED_CHALLENGE` evidence.
The cross-protocol subscriber association remains `NOT_ESTABLISHED`, so Cx/Dx is
not claimed.

### SDP, RTP/RTCP and IMS media

SDP negotiation is not media delivery. A missing RTP observation is missing
evidence at the observed vantage, not a media failure. No RTP or RTCP packet is
present in the four currently available captures, so no current media-delivery,
two-way-audio, MOS, jitter, packet-loss or call-success conclusion is made.

Historical media-pipeline acceptance remains recorded as historical evidence. It
is not presented as current replay.

### Rx and Gx

Rx and Gx result dimensions remain independent. `5065` is reviewed only inside a
3GPP Experimental-Result with Vendor-ID 10415; a base Result-Code `5065` is an
unreviewed base permanent failure. A Gx rule instruction is not enforcement and a
transaction-level 2xxx does not erase a rule-specific failure report.

The available captures show Rx authorization and Gx rule/flow evidence. They do
not show a shared policy context, policy ownership, PCRF causation, rule
enforcement or Rx-to-RTP ownership.

### Dedicated bearer and EBI

The EPS bearer identity field is four bits and never exceeds 15:

| Value | Domain | Identity qualification |
| --- | --- | --- |
| 0 | Unassigned | Never an assigned bearer identity |
| 1-4 | Extended range | Requires applicable UE and MME capability evidence |
| 5-15 | Conventional | Assignable conventional range |
| Above 15 or malformed | Invalid | Never an extended identity |

The available `volte_call.pcap` and `volte_syntactical_error.pcapng` dedicated
bearer requests carry Bearer Context EBI 0, so the identity relationships remain
`NOT_OBSERVED` with `BEARER_CONTEXT_EBI_NOT_ASSIGNED`. No positive real accepted
bearer generation is claimed.

### Cross-layer evidence

A cross-layer claim requires a semantic witness: a business root, compatible
entity types and relationship scopes, direction, identity domain, lifecycle
epochs, resolved bilateral provenance and no contradiction or promoted transitive
ownership. A connected component alone is insufficient.

At the delivered revision, `volte_call.pcap` produces 352 relationships with 26
established, and `volte_syntactical_error.pcapng` produces 128 with 14
established. Four and two policy-procedure witnesses respectively are semantically
valid. The end-to-end witness is semantically invalid in every available capture,
so no complete real VoLTE chain is claimed. `volte_8apr_100.pcap` produces 16
relationships, all `NOT_OBSERVED`.

### VoLTE troubleshooting

The `volte-troubleshooting` Skill supports knowledge-only, evidence-assisted and
local-PCAP modes. The context builder consumes `analysis.json`, any retained
cross-layer artifact and available standalone IMS/EPC evidence. It reports
explicit evidence availability and does not stop when the cross-layer artifact is
missing.

The four available captures produce bounded reviews with six to ten findings each.
`registerissue.pcap` is reviewed from standalone registration and SIP evidence
even though its cross-layer artifact is absent.

### Operator review and offline routing

The review pack republishes accepted producer conclusions and never re-decodes
the capture. It remains usable after default sensitive-intermediate cleanup. The
offline routing contract covers registration, call setup, no audio, one-way
audio, IPv4/IPv6 media, policy, dedicated bearer, access bearer, GTP-U, standalone
registration, EBI value domain, knowledge-only, evidence-assisted, local-PCAP and
agent-evaluation tasks.

### Agent evaluation

The evaluation corpus provides 25 scenarios, each with a positive and a negative
structured assessment, plus ten adversarial cases. The deterministic evaluator is
Level B: it validates structured claims, critical-failure overrides, negation,
quotation, conditionality, contradiction, keyword stuffing and semantic-review
requirements. It does not prove natural-language semantic competence.

Level C human review and Level D actual offline model execution are
`NOT_VERIFIED`. No model answer is fabricated.

## Scope boundaries

This rebaseline qualifies the supported IMS Skill package and workflows. It does
not qualify every IMS standard, every deployment, every vendor implementation,
every model or every possible VoLTE call. It does not implement
implementation-specific source mappings and does not provide end-to-end fault
isolation.

## Recommendation

The supported IMS scope is suitable for maintenance-mode development: keep the
accepted semantics, local references, regression suites and acceptance-debt
inventory stable, and add capability only through a separately authorized track.
The open real-evidence items in `docs/IMS-ACCEPTANCE-DEBT.md` remain mandatory
before any broader operational claim.

The next EPC or 5GC capability rebaseline is not started by this document.
