# IMS Acceptance Debt Inventory

This is the durable, local inventory of IMS acceptance evidence that is still
missing or only historically verified. It prevents real-evidence debt from
disappearing when a milestone ends.

Status vocabulary:

| Status | Meaning |
| --- | --- |
| `VERIFIED_CURRENT` | Replayed against the delivered revision with the pinned capture. |
| `HISTORICAL_ONLY` | Verified in an earlier accepted revision; not replayed at the delivered revision. |
| `AVAILABLE_NOT_REPLAYED` | Authorized capture is locally present but was not replayed for this inventory. |
| `UNAVAILABLE` | The exact capture is not locally available. |
| `OPEN` | Required acceptance evidence does not exist yet. |
| `BLOCKED` | Acquisition or authorization is unresolved. |

An unavailable capture is not an implementation defect. A capability is not
marked unproven merely because its historical sample is unavailable today.
Historical acceptance is never presented as current exact-SHA replay.

## Authorized capture inventory

| Capture | Size (bytes) | SHA-256 | Availability | Current replay |
| --- | ---: | --- | --- | --- |
| `volte_call.pcap` | 369437 | `4445dcc0837e0fd9cc285b3f42a7bc8c4fbdeb9c3d8bbc9227e4167bdbe864c7` | Available | Replayed at the delivered revision |
| `volte_syntactical_error.pcapng` | 204396 | `5c75bbe926af455bea0949df4ad671c82c4eecc51501a18139850d49c302cf73` | Available | Replayed at the delivered revision |
| `volte_8apr_100.pcap` | 7877489 | `1f855cfe76c38c64dafb6616dd81d2e76ec874ace9d087a1c8e1c0e969522d7e` | Available | Replayed at the delivered revision |
| `registerissue.pcap` | 4691 | `01168d31a00b49ca67207c2d9c991021eb8e36311eef2dc7dd8247c28a64cbd4` | Available | Replayed at the delivered revision |
| `volte.pcapng` | Unknown | Unknown | Unavailable | Not replayed |
| `0618_41701_4.pcap` | Unknown | Unknown | Unavailable | Not replayed |
| `nonipsec_reg.pcapng` | Unknown | Unknown | Unavailable | Not replayed |
| `nonipsec_to_ipsec_call.pcapng` | Unknown | Unknown | Unavailable | Not replayed |
| `ipsec_to_nonipsec_call.pcapng` | Unknown | Unknown | Unavailable | Not replayed |
| `403_unauthorized_filtered.pcapng` | Unknown | Unknown | Unavailable | Not replayed |
| `486_busy.pcapng` | Unknown | Unknown | Unavailable | Not replayed |
| `503_service_unavailable.pcapng` | Unknown | Unknown | Unavailable | Not replayed |
| `volte1(1).pcap` (pinned Rx sample) | 948381 | `0e53d8fa8783cde71e997008fef7e332a810f9ff9a8d1ca7bd2e693265372df5` | Unavailable | Not replayed |

Raw captures, extracted bodies, subscriber identities, RTP payloads and
endpoint keys remain outside Git. Reproduction uses the pinned local copy only;
no silent download or replacement occurs.

## IMS review debt

| Item | Required acceptance evidence | Existing evidence | Status | Blocking reason | Reproduction | Implementation | Synthetic | Historical real | Current replay |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Exact 403 review | A capture with an observed SIP 403 and its transaction | Local reviewed 403 interpretation | `OPEN` | Exact sample unavailable | Acquire or authorize a 403 capture | Yes | Yes | No | No |
| Exact 486 review | A capture with an observed 486 busy response | Local reviewed 486 interpretation | `OPEN` | Exact sample unavailable | Acquire or authorize a 486 capture | Yes | Yes | No | No |
| Exact 503 review | A capture with an observed 503 response | Local reviewed 503 interpretation | `OPEN` | Exact sample unavailable | Acquire or authorize a 503 capture | Yes | Yes | No | No |
| Positive real REGISTER challenge/retry | One registration procedure with a challenge followed by an authorized retry | `volte_call.pcap` has 6 challenges and 2 associated retries | `PARTIAL` | `CANDIDATE_RETRY_CHAIN` and unassociated retries remain; no exact one-to-one accepted retry for the standalone sample | Replay a capture with a clean challenge/retry pair | Yes | Yes | Yes | `volte_call.pcap` replayed |

## Rx debt

| Item | Required acceptance evidence | Existing evidence | Status | Blocking reason | Reproduction | Implementation | Synthetic | Historical real | Current replay |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Exact `volte1(1).pcap` replay | Pinned Rx sample at the delivered revision | Pinned hash and historical analysis | `UNAVAILABLE` | Capture not locally present | Restore the pinned 948381-byte sample | Yes | Yes | Yes | No |
| Real RAR/RAA | Observed re-authorization exchange | RAR/RAA producer exists | `OPEN` | Not isolated in current captures | Replay a capture containing RAR/RAA | Yes | Yes | Partial | Partial |
| Real ASR/ASA | Observed abort exchange | ASR/ASA producer exists | `OPEN` | Abort result not observed in current captures | Replay a capture containing ASR/ASA | Yes | Yes | Partial | Partial |
| Real Rx-to-RTP ownership | One Rx media flow uniquely owning an accepted RTP stream | Flow compatibility observed | `OPEN` | No RTP packets in the available captures | Replay a capture with Rx and RTP | Yes | Yes | No | No |

## Gx debt

| Item | Required acceptance evidence | Existing evidence | Status | Blocking reason | Reproduction | Implementation | Synthetic | Historical real | Current replay |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Real CCR-U/CCA-U | Observed update transaction | `volte_call.pcap` and `volte_syntactical_error.pcapng` contain Gx sessions | `PARTIAL` | Lifecycle update coverage is bounded by the capture | Replay a capture with explicit CCR-U | Yes | Yes | Yes | Partial |
| Real Charging-Rule-Report | Observed report with a failure | Rule report producer exists | `OPEN` | No failure report in the current captures | Replay a capture with a rule report failure | Yes | Yes | No | No |

## Cross-layer debt

| Item | Required acceptance evidence | Existing evidence | Status | Blocking reason | Reproduction | Implementation | Synthetic | Historical real | Current replay |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Real shared policy context | Explicit equal context reference across Rx and Gx | Flow compatibility only | `OPEN` | No explicit shared context in the captures | Replay a capture with a shared context reference | Yes | Yes | No | No |
| Real policy ownership | Unique rule under a shared context | Policy procedure witness only | `OPEN` | Shared context missing | Same as above | Yes | Yes | No | No |
| Assigned dedicated bearer identity | Qualified Bearer Context EBI | Observed EBI values are 0 (unassigned) | `OPEN` | No assigned EBI in the available captures | Replay a capture with a nonzero qualified EBI | Yes | Yes | No | No |
| Accepted bearer generation | Accepted response with F-TEID and a generation | Rejected or unresolved transactions only | `OPEN` | No accepted generation observed | Replay a capture with an accepted bearer | Yes | Yes | No | No |
| Access bearer attribution | E-RAB and NAS attribution | Producer and tests exist | `OPEN` | Current attribution remains not established | Replay a capture with accepted access activation | Yes | Yes | Partial | Partial |
| Bearer-to-tunnel generation | Accepted control-plane generation to tunnel | Producer and tests exist | `OPEN` | No accepted generation | Replay a capture with accepted tunnel evidence | Yes | Yes | No | No |
| Tunnel-to-RTP | Decoder-proven inner flow and a matching RTP stream | Producer and tests exist | `OPEN` | No RTP packets in the available captures | Replay a capture with GTP-U and RTP | Yes | Yes | No | No |
| Complete positive real VoLTE chain | One valid semantic witness for the end-to-end claim | Policy procedure witnesses only | `OPEN` | End-to-end witness is semantically invalid in all current captures | Replay a complete positive call | Yes | Yes | No | No |

## Offline product debt

| Item | Required acceptance evidence | Existing evidence | Status | Blocking reason | Reproduction | Implementation | Synthetic | Historical real | Current replay |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Actual offline model-driven Agent execution | A local offline model run with recorded answers | None | `NOT_VERIFIED` | No offline model runtime supplied | Provision a documented local model runtime | Not applicable | Not applicable | No | No |
| Actual Agent troubleshooting quality | Human-reviewed answers from an offline Agent | Manually authored fixtures only | `NOT_VERIFIED` | Depends on the previous item | Same as above | Not applicable | Level B only | No | No |
| Windows/SMB permission equivalence | Verified owner-only semantics on SMB | POSIX behavior verified on Linux | `OPEN` | Windows/SMB ACL behavior is environment-dependent | Run the offline tests on the target SMB platform | Yes | Yes | Partial | Not run |
| Remaining sensitive-intermediate limits | An explicit limitation list | Cleanup and keyed identity controls | `PARTIAL` | Some local intermediate projections depend on host ACLs | Re-audit after platform changes | Yes | Yes | Yes | Yes |
| Repository-wide EPC/5GC/IMS Agent qualification | Qualification across all domains | IMS-focused corpus | `OPEN` | Out of the supported scope | A separate authorized track | Partial | Partial | Partial | No |

## Maintenance rules

- Do not close an item because its originating milestone ended.
- Do not convert missing real evidence into an implementation defect without a
  reproduced defect.
- Do not replace a missing real sample with a synthetic fixture.
- Update `Current replay` only after an actual replay at the delivered revision.
- Keep transient execution logs, private paths and sensitive evidence local.
