# Diameter Gx

## Purpose

Provide bounded Diameter Gx (3GPP TS 29.212) policy-control and PCC Rule
evidence on top of accepted `diameter-core` events and transactions. The Skill
answers which Gx messages, IP-CAN session lifecycle observations, rule
instructions, rule reports and reviewed QoS/flow attributes the capture shows.
It does not answer whether a PCC rule was enforced, whether a dedicated bearer
was established, whether user-plane traffic was delivered or whether a call
succeeded.

## Scope

- Gx Application-ID `16777238` command identity for Credit-Control (272,
  CCR/CCA) and Re-Auth (258, RAR/RAA). Application-ID and command code are both
  required; Command-Code 272 under Gy or another application is never assigned
  Gx semantics.
- CC-Request-Type (`1` INITIAL, `2` UPDATE, `3` TERMINATION, `4` EVENT) and
  CC-Request-Number evidence. EVENT_REQUEST is preserved but is not a reviewed
  Gx IP-CAN session lifecycle request.
- Capture-local IP-CAN session model grouped only by an internally observed
  Session-Id; the raw Session-Id is never published.
- PCC Rule instructions: Charging-Rule-Install (1001), Charging-Rule-Remove
  (1002), dynamic Charging-Rule-Definition (1003), predefined
  Charging-Rule-Name (1005) and Charging-Rule-Base-Name (1004) references.
- Rule-level reports: Charging-Rule-Report (1018), PCC-Rule-Status (1019) and
  Rule-Failure-Code (1031).
- Bounded rule history per capture-local rule identity, including repeated
  instructions, definition conflict, removal without an observed install and a
  report without an observed instruction.
- QoS-Information (1016) with QoS-Class-Identifier (1028),
  Allocation-Retention-Priority (1034), GBR/MBR and APN-AMBR values, plus
  Flow-Information (1058) direction, bounded Flow-Description parsing and
  capture-scoped HMAC endpoint references.
- Independent result dimensions: header error flag, base Result-Code, 3GPP
  Experimental-Result, application result, Diameter Core transaction status and
  per-rule report status.

## Non-Goals

- No Diameter base-header parsing, AVP extraction or Request/Answer correlation.
- No Rx, Cx/Dx, Sh, Gy or Ro application semantics.
- No rule enforcement, bearer, E-RAB, NAS, RTP-delivery, QoS-measurement or
  call-success verdict.
- No Rx-to-Gx, Gx-to-GTPv2-C, Gx-to-S1AP/NAS or Gx-to-RTP ownership correlation.
- No Session-Id/Call-ID join, subscriber identity bridge or cross-capture
  session continuity.
- No reconstruction of an unobserved predefined rule definition.

## Inputs

- Diameter Core event JSONL (`diameter-event.schema.json` records).
- Diameter Core transaction JSON (`diameter-transaction.schema.json` document).
- Optional owner-only 32-byte HMAC key and the capture SHA-256 for
  capture-scoped rule identities and flow endpoint references.

## Outputs

- Gx analysis JSON (`schemas/diameter-gx-analysis.schema.json`).
- Gx policy-control timeline text.

## Evidence behaviour

- Application-ID `16777238` filters Gx events; other applications are ignored.
- Every supported Gx event must be covered by an accepted transaction. An
  unknown Gx command is preserved in an unsupported-command inventory without
  receiving lifecycle semantics.
- Grouped child structure is published only when Diameter Core marks the AVP
  `DECODED`. An undecoded grouped AVP is published as structure-not-proven.
- Rule names and Flow-Description values are read internally only to compute
  capture-scoped HMAC references; the raw values are never published.
- A rule instruction is `RULE_INSTALL_INSTRUCTION_OBSERVED` or
  `RULE_REMOVE_INSTRUCTION_OBSERVED`, never a confirmed enforcement action.
- Every observation publishes `RULE_ENFORCEMENT_NOT_PROVEN`,
  `BEARER_ESTABLISHMENT_NOT_PROVEN` and `MEDIA_DELIVERY_NOT_PROVEN`.
- A 2xxx transaction with an explicit rule failure report is preserved as
  `TRANSACTION_SUCCESS_WITH_RULE_FAILURE_REPORTED`, not collapsed into one
  verdict.

## Failure behaviour

- Invalid Core input, uncovered Gx events, mismatched transaction identity or an
  unsupported correlation is rejected with a non-zero exit.
- No Gx observation is `NO_GX_OBSERVATIONS` (exit 3), not an EPC or IMS failure.
- Without a local HMAC key, rule identities are `UNAVAILABLE`; no rule history
  is manufactured and no raw rule name is published.

## Dependencies

- Required: `diameter-core` (accepted event and transaction artifacts).
- Optional privacy primitive: the `sdp-rtp` capture-scoped endpoint HMAC helper
  for comparable flow endpoint references.

## Testing

- `tests/test_diameter_gx.py` with sanitized synthetic Core artifacts.
- Fixtures: `examples/core/`; expected: `examples/expected/`.
- Validator: `scripts/validate-diameter-gx.py`.
