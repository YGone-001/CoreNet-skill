# Failure cases

| Case | Behaviour |
| --- | --- |
| Command-Code 272 under a non-Gx Application-ID | Ignored; never assigned Gx semantics. |
| Unknown command under the Gx Application-ID | Preserved in `unsupported_command_inventory`; no lifecycle semantics. |
| Gx event not covered by an accepted transaction | Rejected as invalid input. |
| Matched transaction with disagreeing Hop-by-Hop / End-to-End / command / Application-ID | Rejected. |
| Missing Answer (open request) | `OPEN_REQUEST` with `ANSWER_NOT_OBSERVED`. |
| Answer without a selected request | `RESPONSE_ONLY` / `AMBIGUOUS` preserved. |
| Missing Session-Id | Unresolved capture-local session; no cross-capture identity. |
| Missing CC-Request-Type or CC-Request-Number | Observation retained; missing attribute published. |
| EVENT_REQUEST (4) on Gx | Preserved; not treated as an IP-CAN lifecycle request. |
| Duplicate CC-Request-Number | Duplicate observation count; events are not merged. |
| Same number with different request types | Conflict published; no preferred value chosen. |
| Grouped AVP not decoded by the dissector | Structure-not-proven; children not inferred. |
| Grouped AVP with children truncated | Omitted child count published. |
| Code present with the wrong Vendor-ID | Not matched to the reviewed AVP; retained as an unreviewed namespace. |
| Missing result evidence | `MISSING`; never treated as success or failure. |
| Duplicate distinct result values | `DUPLICATE`. |
| Base and 3GPP results together | `DUAL_BASE_AND_EXPERIMENTAL`; not automatically contradictory. |
| Success response with a rule failure report | `TRANSACTION_SUCCESS_WITH_RULE_FAILURE_REPORTED`. |
| Report without an observed installation | Retained; `report_without_observed_instruction = true`. |
| Removal without an observed installation | Retained; `removal_without_observed_instruction = true`. |
| Same rule identity with differing definitions | `definition_conflict = true`; both definitions retained. |
| Predefined rule referenced without a definition | `predefined_definition_not_observed = true`; no definition reconstructed. |
| Malformed Flow-Description | `MALFORMED`; no direction or endpoint inference. |
| No local HMAC key | Rule and flow references `UNAVAILABLE`; no association is manufactured. |
| No Gx observations | `NO_GX_OBSERVATIONS` (exit 3); not an EPC or IMS failure. |

## Explicit non-assertions

- Gx rule instruction is not rule enforcement.
- Gx QCI/GBR evidence is not dedicated-bearer or throughput evidence.
- Gx flow evidence is not RTP ownership or media delivery.
- Gx RAR/RAA is not proof that a pushed policy was applied.
- Gx CCR-T/CCA-T is not proof of bearer or call release.
