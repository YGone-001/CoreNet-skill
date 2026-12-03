# Evidence model

## Result dimensions

Six independent dimensions are preserved:

1. Diameter header error flag (`E` bit).
2. Base Result-Code (268).
3. 3GPP Experimental-Result (297/298, Vendor-ID 10415).
4. Application result derived from the reviewed outcome.
5. Diameter Core transaction status (matched, open, response-only, ambiguous).
6. Per-PCC-rule report status and failure code.

A dual base + Experimental-Result response is `DUAL_BASE_AND_EXPERIMENTAL`, not
an automatic contradiction. Duplicate distinct values in one namespace are
`DUPLICATE`. An unreviewed code keeps its numeric code and name `null`.

Base classification: 2xxx SUCCESS, 3xxx PROTOCOL_ERROR, 4xxx
TRANSIENT_FAILURE, 5xxx PERMANENT_FAILURE, otherwise UNKNOWN.

## Observation findings

| Finding | Meaning |
| --- | --- |
| `SUCCESS_RESPONSE_OBSERVED` | a reviewed success response was observed |
| `TRANSACTION_REJECTED_BY_RESULT` | a reviewed failure result was observed |
| `RESULT_NOT_OBSERVED` | the answer carried no reviewed result |
| `ANSWER_NOT_OBSERVED` | no answer was selected by Diameter Core |
| `TRANSACTION_SUCCESS_WITH_RULE_FAILURE_REPORTED` | success response plus an explicit rule failure report |
| `TRANSACTION_SUCCESS_WITH_INACTIVE_RULE_REPORT` | success response plus an inactive/temporarily inactive rule report |

A transaction finding is never merged with rule enforcement. Each observation
publishes `RULE_ENFORCEMENT_NOT_PROVEN`, `BEARER_ESTABLISHMENT_NOT_PROVEN` and
`MEDIA_DELIVERY_NOT_PROVEN`.

## Evidence levels

- OBSERVED: a Gx message, AVP or frame present in the accepted Core artifact.
- DERIVED: a deterministic projection such as session grouping, rule identity,
  QoS projection or finding classification.
- INFERRED / HYPOTHESIS / CONFIRMED: not published by this producer. The Skill
  never confirms enforcement, bearer establishment, media delivery or call
  success.

## Provenance

Every observation, instruction, report, QoS projection, flow and session
carries the accepted transaction reference, capture-scoped event reference and
source frame. Cross-capture references are rejected, never re-anchored.

## Bounded output

Observation, session, rule, QoS and flow lists are capped and publish an
explicit omitted count. Truncation never claims full coverage.
