# Capture-local IP-CAN session evidence

A Gx session is a capture-local observation set. Grouping uses an internally
observed Session-Id (263); the raw value is never published. Sessions are
published as ordinal references `gx-session:<capture>:<index>`, or
`gx-session-unresolved:<capture>:<index>` when no Session-Id was observable.

## Published session fields

- `identity_status`: `ESTABLISHED` or `UNRESOLVED`.
- `session_scope`: always `CAPTURE_LOCAL`.
- transaction and observation references, first and last frame.
- initial, update, termination, event and re-auth request observations.
- observed CC-Request-Number list and sequence status.
- duplicate and conflicting request-number counts.
- observed result history.
- `enforcement_status = RULE_ENFORCEMENT_NOT_PROVEN` and
  `service_success_status = IP_CAN_SERVICE_SUCCESS_NOT_PROVEN`.

## Lifecycle status

| Status | Meaning |
| --- | --- |
| `INITIAL_AND_TERMINATION_OBSERVED` | both boundaries observed in this capture |
| `INITIAL_WITHOUT_TERMINATION` | initial observed, no termination observed |
| `CAPTURE_BEGINS_MID_SESSION` | update/termination observed without an initial request |
| `CCR_REQUEST_WITHOUT_LIFECYCLE_TYPE` | CCR observed without a reviewed lifecycle request type |
| `RE_AUTH_ONLY_OBSERVED` | only RAR/RAA traffic observed |
| `RESPONSE_ONLY_OBSERVED` | only answers observed |
| `SESSION_IDENTITY_UNRESOLVED` | no Session-Id could be associated |

## Explicit non-inferences

- An isolated CCA does not establish a session.
- A partial capture does not prove complete session history.
- Absence of termination traffic does not prove termination.
- A missing answer does not prove a timeout.
- Session identity never continues across captures.
- Observed session boundaries do not prove end-to-end IP-CAN service success.

CC-Request-Number handling keeps repeated identical values as duplicate
observations (retransmission-style) and reports a number mapped to more than one
request type as a conflict. Neither case is silently merged.
