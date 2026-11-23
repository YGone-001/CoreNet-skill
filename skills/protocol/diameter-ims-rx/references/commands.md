# Rx commands

All Rx commands require Application-ID `16777236`. The same command code in a
different Application-ID is never assigned Rx semantics.

| Code | Request | Answer | Procedure | Reviewed AVP focus |
| --- | --- | --- | --- | --- |
| 265 | AAR | AAA | AA | AF-Application-Identifier, Media-Component-Description, Supported-Features, Specific-Action, Subscription-Id |
| 258 | RAR | RAA | Re-Auth | Re-Auth-Request-Type, Media-Component-Description |
| 274 | ASR | ASA | Abort-Session | Abort-Cause |
| 275 | STR | STA | Session-Termination | Termination-Cause |

## Transaction status

The Skill consumes the accepted Diameter Core transaction status:

- `MATCHED`: a request and answer with agreeing Hop-by-Hop and End-to-End IDs.
- `OPEN_REQUEST`: a request without an observed answer.
- `RESPONSE_ONLY`: an answer without a selected request.
- `AMBIGUOUS`: an answer with retained candidate references.

Every Rx event must be covered by an accepted transaction. An uncovered Rx event
is rejected rather than silently dropped.

## Procedure outcome

The Skill publishes a command-aware procedure outcome, for example
`AUTHORIZATION_SUCCESS_RESPONSE_OBSERVED`,
`RE_AUTH_REJECTED_BY_BASE_RESULT`, `ABORT_SUCCESS_RESPONSE_OBSERVED` and
`TERMINATION_RESULT_NOT_OBSERVED`. These describe the observed Diameter response
only.

## Non-assertions

- An AAR/AAA success does not prove media authorization installation.
- A RAR/RAA does not prove that a new policy was installed.
- An ASR/ASA does not prove that RTP streams stopped.
- An STR/STA does not prove that a SIP Dialog was released or a bearer deleted.