# Failure cases

| Case | Behaviour |
| --- | --- |
| Command code observed under a non-Rx Application-ID | Ignored; never assigned Rx semantics. |
| Unknown command under the Rx Application-ID | Preserved numerically in Core; not given Rx semantics. |
| Rx event not covered by an accepted transaction | Rejected as invalid input. |
| Matched transaction with disagreeing Hop-by-Hop / End-to-End / command / Application-ID | Rejected. |
| Missing Answer (open request) | `OPEN_REQUEST` with `ANSWER_NOT_OBSERVED`. |
| Answer without a selected request | `RESPONSE_ONLY` / `AMBIGUOUS` preserved. |
| Grouped AVP not decoded by the dissector | Structure-not-proven; children not inferred. |
| Grouped AVP with children truncated | Omitted child count published. |
| Code present with the wrong Vendor-ID | Not matched to the reviewed AVP; retained as an unreviewed vendor namespace. |
| Vendor-ID 13019 AVP | Separate vendor namespace; never mapped to 3GPP. |
| Missing result evidence | `MISSING`; never treated as success or failure. |
| Duplicate distinct result values | `DUPLICATE`. |
| Base and 3GPP results together | `DUAL_BASE_AND_EXPERIMENTAL`; not automatically contradictory. |
| Malformed Flow-Description | `MALFORMED`; no direction or endpoint inference. |
| No local HMAC key | Flow endpoints `UNAVAILABLE`; no association is manufactured. |
| No Rx observations | `NO_RX_OBSERVATIONS` (exit 3); not an IMS failure. |

## Explicit non-assertions

- AAA success is not bearer establishment.
- ASR/ASA is not proof that RTP stopped.
- STR/STA is not proof that a SIP Dialog was released or a bearer was deleted.
- Rx authorization success with one RTP stream is not two-way media success.