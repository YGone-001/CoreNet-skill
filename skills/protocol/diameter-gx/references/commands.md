# Gx commands

All Gx commands require Application-ID `16777238`. Command-Code 272 in another
application (for example Gy Application-ID 4) is never assigned Gx semantics.

| Code | Request | Answer | Procedure | Reviewed AVP focus |
| --- | --- | --- | --- | --- |
| 272 | CCR | CCA | Credit-Control | CC-Request-Type, CC-Request-Number, QoS-Information, Charging-Rule-Report, Event-Trigger, IP-CAN-Type, RAT-Type |
| 258 | RAR | RAA | Re-Auth | Re-Auth-Request-Type, Charging-Rule-Install, Charging-Rule-Remove, QoS-Information |

## CC-Request-Type

| Value | Name | Gx IP-CAN lifecycle |
| ---: | --- | --- |
| 1 | INITIAL_REQUEST | yes |
| 2 | UPDATE_REQUEST | yes |
| 3 | TERMINATION_REQUEST | yes |
| 4 | EVENT_REQUEST | no; preserved without lifecycle semantics |

A CCR without both CC-Request-Type and CC-Request-Number keeps the observation
and publishes the missing attribute; no request type is invented.

## Transaction status

The Skill consumes the accepted Diameter Core transaction status:

- `MATCHED`: a request and answer with agreeing Hop-by-Hop and End-to-End IDs.
- `OPEN_REQUEST`: a request without an observed answer.
- `RESPONSE_ONLY`: an answer without a selected request.
- `AMBIGUOUS`: an answer with retained candidate references.

Every supported Gx event must be covered by an accepted transaction. An unknown
Gx command is published in `unsupported_command_inventory` and never given Gx
lifecycle meaning.

## Procedure outcome

The Skill publishes a command-aware outcome, for example
`CCR_INITIAL_SUCCESS_RESPONSE_OBSERVED`,
`CCR_UPDATE_REJECTED_BY_BASE_RESULT`, `CCR_TERMINATION_ANSWER_NOT_OBSERVED` and
`RAR_RE_AUTH_SUCCESS_RESPONSE_OBSERVED`. These describe the observed Diameter
response only.

## Non-assertions

- A CCR-I/CCA-I pair does not prove that an IP-CAN bearer or session exists in
  the network.
- A RAR/RAA does not prove that a pushed rule was enforced.
- A CCR-T/CCA-T does not prove bearer release, RTP teardown or call release.
- A missing answer is not a locally inferred timeout.
