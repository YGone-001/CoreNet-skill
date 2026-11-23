# Diameter IMS Rx

## Purpose

Provide bounded Diameter Rx (3GPP TS 29.214) application-message and media
authorization evidence on top of accepted `diameter-core` events and
transactions. The Skill answers which Rx messages and reviewed AVP structure the
capture shows. It does not answer whether media was authorized in the PCRF,
whether a dedicated bearer was established, whether RTP was delivered or whether
audio works.

## Scope

- Rx Application-ID 16777236 command identity for AA (265, AAR/AAA), Re-Auth
  (258, RAR/RAA), Abort-Session (274, ASR/ASA) and Session-Termination (275,
  STR/STA). Application-ID and command code are both required; a shared command
  code in another application is never assigned Rx semantics.
- Reviewed Rx AVP presence with exact `(code, vendor-id, vendor-specific flag)`
  identity, occurrence counts and decoder-proven grouped child structure.
- Media-component evidence: Media-Component-Description, Media-Sub-Component,
  Flow-Description (direction and endpoints reduced to capture-scoped HMAC
  references), Flow-Number, Flow-Usage, Flow-Status, Media-Type,
  Media-Component-Number, Codec-Data presence and Specific-Action.
- Independent result dimensions: header error flag, base Result-Code, 3GPP
  Experimental-Result (vendor 10415), application result and transaction status.
  A dual base + experimental result is preserved as a valid combination, not an
  automatic contradiction.
- Exact frame/occurrence and transaction provenance back to Diameter Core.

## Non-Goals

- No Diameter base-header parsing, AVP extraction or Request/Answer correlation.
- No Gx, Cx/Dx, Sh, Ro/Gy or other application semantics.
- No bearer, RTP-delivery, QoS, audio or call-success verdict.
- No Session-Id to SIP Call-ID join and no subscriber identity bridge.
- No raw Session-Id, Subscription-Id, origin/destination identity,
  Flow-Description endpoint values, Codec-Data or authentication material.

## Inputs

- Diameter Core event JSONL (`diameter-event.schema.json` records).
- Diameter Core transaction JSON (`diameter-transaction.schema.json` document).
- Optional owner-only 32-byte HMAC key and the capture SHA-256 for
  capture-scoped flow endpoint references.

## Outputs

- Rx analysis JSON (`schemas/diameter-ims-rx-analysis.schema.json`).
- Rx application timeline text.

## Evidence behaviour

- Application-ID 16777236 filters Rx events; other applications are ignored.
- Every Rx event must be covered by an accepted transaction; an uncovered Rx
  event is rejected rather than silently dropped.
- Grouped child structure is published only when Diameter Core marks the AVP
  `DECODED`. An undecoded grouped AVP is published as structure-not-proven.
- A protected AVP is presence-only. Flow-Description endpoint values are read
  internally only to compute capture-scoped HMAC references; the raw rule is
  never published.
- An AAA 2xxx is `AUTHORIZATION_SUCCESS_RESPONSE_OBSERVED`, never bearer or media
  success. Every observation publishes `BEARER_ESTABLISHMENT_NOT_PROVEN` and
  `RTP_DELIVERY_NOT_PROVEN`.

## Failure behaviour

- Invalid Core input, uncovered Rx events, mismatched transaction identity or
  unsupported correlation is rejected with a non-zero exit.
- No Rx observation is `NO_RX_OBSERVATIONS` (exit 3), not an IMS failure.

## Dependencies

- Required: `diameter-core` (accepted event and transaction artifacts).
- Optional privacy primitive: the `sdp-rtp` capture-scoped endpoint HMAC helper
  for comparable flow endpoint references.

## Testing

- `tests/test_diameter_ims_rx.py` with sanitized synthetic Core artifacts.
- Fixtures: `examples/core/`; expected: `examples/expected/`.