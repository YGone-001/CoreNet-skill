# EPC Acceptance Debt Inventory

This is the durable EPC acceptance-debt record. It preserves open items across
milestone transitions and references the IMS inventory for shared evidence
instead of duplicating its authoritative ownership.

Status vocabulary: `OPEN`, `PARTIAL`, `BLOCKED`, `CLOSED`, `NOT_VERIFIED`.
Priority: `Critical` correctness/foundational, `High` practical troubleshooting, `Medium`
coverage extension, `Low` optional.

## Knowledge debt

| Item | Existing implementation | Existing tests | Historical real | Current real | Status | Blocking reason | Closure work | Dependencies | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| EPC performance troubleshooting playbook | Generic Linux and GTP-U references only | Foundation and GTP-U tests | None recorded | Not observed | `OPEN` | No EPC-specific performance reference | Add local playbook for counters, queues, CPU/SoftIRQ, MTU, offload and measurement isolation | Foundation Linux references | High |
| Paging/Service Request/TAU/mobility playbooks | `references/idle-mobility.md` and `idle-mobility-playbooks.md` | Domain idle-mobility tests | None recorded | Not observed | `CLOSED` | None for the supported scope | Keep playbooks synchronized with supported procedures | S1AP/NAS implementation | Critical |
| EPC CUPS role knowledge | Generic PFCP N4/5GC references | PFCP tests | None recorded | Not observed | `OPEN` | No SGW-C/SGW-U or PGW-C/PGW-U role model | Document EPC CUPS scope or declare it unsupported | PFCP ownership decision | Medium |
| Clause-level S6a normative review | TS 29.272 document identity and decoder-table verification | Diameter EPC tests | Accepted | Replayed | `PARTIAL` | PDF clause text was not downloaded | Review cited clauses against an authorized local source | Authorized standards access | High |
| Clause-level S1AP/NAS/GTPv2 review | Reviewed against TShark 4.x decoder tables and local references | Protocol tests | Accepted | Replayed | `PARTIAL` | Full specification clause review not recorded | Record clause-level provenance per supported procedure | Authorized standards access | Medium |

## Implementation debt

| Item | Existing implementation | Existing tests | Historical real | Current real | Status | Blocking reason | Closure work | Dependencies | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Paging evidence | `s1ap` bounded Paging extraction; `epc-procedures` keyed projection and Paging-response association | `test_s1ap.py`, `test_epc_idle_mobility.py` | Synthetic positive witness | 3 observed in `volte_call.pcap`; no proven response in the pinned corpus | `OPEN` (fully scoped synthetic positive only) | S-TMSI alone lacks the MME group; no proven real response | Supply verified bilateral allocator evidence and replay an authorized capture with matching keyed identity and GUMMEI | Real capture | Critical |
| Service Request / TAU / Detach | `nas-eps` bounded extraction; `epc-procedures` recovery records | `test_nas_eps.py`, `test_epc_idle_mobility.py` | Synthetic positive witness | Classic SR with Initial Context Setup; access recovery established in two pinned captures; extended SR/reject, 16 TAU and 3 detach observations | `CLOSED` (implementation, synthetic-positive and real access recovery); real continuity `OPEN` | Access-context recovery is established on real captures; real logical continuity and tunnel replacement remain ambiguous because several session contexts share the control-plane TEID/endpoint | Replay a capture with one unique session context, release, Modify Bearer and post-recovery GTP-U | Real capture | Critical |
| EMM status message | Name only | None | None | Not observed | `OPEN` | Outside the bounded NAS-EPS set | Add bounded evidence when required | NAS-EPS contract | Low |
| S1/X2 handover and Path Switch | Names only | None | None | Not observed | `OPEN` | No procedure producer | Add bounded mobility evidence with old/new context scope | S1AP/X2AP decision | High |
| GTPv2 Bearer Resource Command / indirect forwarding | Not implemented | None | None | Not observed | `OPEN` | Outside the bounded message set; DDN is now supported | Extend GTPv2-C only through a later authorized task | GTPv2-C contract | Medium |
| S6a CLR/IDR/DSR/PUR/NOR | `KNOWN_UNSUPPORTED` | Bounded tests | None | Not observed | `OPEN` | Outside AIR/ULR scope | Add per-command evidence when required | Diameter EPC contract | Medium |
| EPC CUPS semantics | Generic PFCP only | PFCP tests | None | Not observed | `OPEN` | No EPC CUPS applicability proof | Define EPC CUPS scope and required PFCP profile | PFCP/EPC architecture | Medium |
| Global EPC failure boundary | Per-subject boundary only | `test_epc_failure_boundary.py` (60) | Accepted | Replayed | `PARTIAL` | Independent subjects must not be merged | Add a documented cross-subject policy only if evidence supports it | Domain evidence | High |
| Dedicated EPC troubleshooting workflow | Scoped idle/mobility analysis and playbooks; generic VoLTE Skill covers some EPC evidence | EPC domain and evaluator tests | Accepted | Partial | `PARTIAL` | Scoped evidence exists, not a complete EPC troubleshooting product | Extend to handover, mobility and performance in later authorized work | Handover evidence, routing | Critical |

## Evidence-integrity debt

| Item | Existing implementation | Existing tests | Historical real | Current real | Status | Blocking reason | Closure work | Dependencies | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S11↔S5/S8 session identity bridge | Explicitly `NOT_ESTABLISHED` without a reviewed bridge | Session identity tests | Partial | Partial | `PARTIAL` | No reviewed SGW identity bridge | Define a reviewed bridge from actual evidence | Real positive capture | High |
| Attach↔session association | `NOT_ESTABLISHED` | Joint tests | Partial | Partial | `PARTIAL` | No reviewed subscriber/UE bridge | Define a privacy-safe bridge | Real positive capture | High |
| Bearer generation closure | Lifecycle requires accepted release naming the endpoint | Lifecycle tests (97) | Accepted | 0 closures in all captures | `PARTIAL` | Real releases do not name the S1-U endpoint | Preserve open generations; acquire a closing capture | Real positive capture | High |
| Extended EBI 1–4 qualification | Now `ITEM_IDENTITY_EXTENDED_UNQUALIFIED`; no association without capability | Session identity tests (128) | N/A | Observed EBI 0 only | `CLOSED` (for the supported scope) | EPC producers do not ingest UE/MME capability evidence | Keep values unqualified; do not promote | Capability evidence if ever added | Critical |
| GTP-U S1-U ownership | Requires capture-scoped receiving endpoint | S1-U tests (48) | Partial | `supported=0/1`, `unbound=6/3/5` | `PARTIAL` | Most streams lack a matching advertised endpoint | Preserve unbound streams; acquire a positive capture | Real positive capture | High |
| Cross-protocol semantic witness | Shared producer with capture identity, lifecycle and provenance checks | 78 cross-layer tests | Accepted | Policy witnesses only | `PARTIAL` | No complete real end-to-end witness | Preserve explicit invalidity; acquire positive real evidence | Real positive capture | High |

## Testing debt

| Item | Existing implementation | Existing tests | Historical real | Current real | Status | Blocking reason | Closure work | Dependencies | Priority |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Paging/Service Request/TAU/Detach tests | Producers implemented | Positive, negative and adversarial Domain tests | None | Not observed | `CLOSED` (synthetic) | Real evidence remains absent | Acquire/replay a positive capture | Authorized corpus | Critical |
| Positive real bearer generation | No accepted generation observed | Synthetic positive generation tests | None | `NOT_OBSERVED` | `OPEN` | Capture lacks accepted generation | Acquire/replay a positive capture | Authorized corpus | High |
| EPC Level C human review | Manually authored fixtures only | Level B pilot | N/A | N/A | `NOT_VERIFIED` | No generated answers | Review actual Agent answers with the rubric | Offline model runtime | Medium |
| EPC Level D model execution | None | None | N/A | N/A | `NOT_VERIFIED` | No offline model runtime | Run a genuine offline model evaluation | Authorized local model | Medium |

## Real operational debt

| Item | Required evidence | Existing evidence | Status | Blocking reason | Closure work | Priority |
| --- | --- | --- | --- | --- | --- | --- |
| Positive real accepted bearer generation | Accepted Create/Update Bearer with assigned conventional EBI | Rejected or unresolved only | `OPEN` | No accepted generation in the four captures | Acquire/replay a positive capture | High |
| Real S1-U/GTP-U ownership | Decoder-proven inner flow and matching bearer endpoint | GTP-U packets exist; ownership mostly unsupported/unbound | `PARTIAL` | No matched advertised endpoint | Acquire a capture with a matching endpoint | High |
| Real paging/Service Request/TAU/Detach/DDN | Procedure evidence | Paging, DDN/DDA, service request/reject, TAU and detach observed in the pinned corpus | `PARTIAL` | Observations are real; DDN Failure Indication, paging-response ownership and post-recovery user-plane delivery are not observed | Add a capture covering failure indication and proven recovery | High |
| EPC-specific Golden Capture cases | Sanitized EPC benchmark cases | Golden corpus is 5GC-only | `OPEN` | No authorized EPC corpus case | Add authorized EPC cases with provenance | Medium |
| Historical EPC acceptance preservation | Prior accepted replay records | Shared IMS/EPC captures | `PARTIAL` | Historical scope is bounded | Keep in this inventory; no exact-SHA claim | High |

## Offline readiness debt

| Item | Existing evidence | Status | Blocking reason | Closure work | Priority |
| --- | --- | --- | --- | --- | --- |
| Clean-copy network-isolated EPC workflow | Historical: a Git-free export passed three validators and ran `unshare -n` on `volte_call.pcap`. The synthetic EPC Golden case now checks the Domain, Evidence Review and Failure Boundary without a decoder. | Historical bounded replay; exact-revision OS isolation `OPEN` | The ordinary synthetic result and default readiness do not demonstrate an OS-level boundary or raw capture replay. | Repeat the candidate export inside an authorized network namespace and record the exact tree and results. | Critical |
| Endpoint-key Git dependency | Repository/package detection now works without `.git`; regression test added | `CLOSED` | None | Preserve the marker-based test | High |
| Windows/SMB permission equivalence | POSIX owner-only behavior verified; SMB ACL behavior environment-dependent | `OPEN` | Cannot claim equivalence without evidence | Run tests on the target SMB platform | Medium |
| Missing-tool behavior | TShark and missing-input tests pass | `CLOSED` (for covered cases) | None | Extend if new entrypoints are added | High |

## Agent evaluation debt

| Item | Existing evidence | Status | Blocking reason | Closure work | Priority |
| --- | --- | --- | --- | --- | --- |
| EPC scenario coverage | 6 scenarios, 6 positive + 6 negative fixtures, Level B PASS | `PARTIAL` | Representative pilot, not a broad corpus | Extend after implementation milestones | High |
| EPC adversarial coverage | Reuses VoLTE adversarial patterns; EPC-specific unsafe-remediation cases are not yet separate | `PARTIAL` | Pilot scope | Add EPC adversarial fixtures | Medium |
| Actual offline model execution | None | `NOT_VERIFIED` | No local model runtime | Run a genuine offline model evaluation | Medium |
| Human semantic review | None | `NOT_VERIFIED` | No generated answers | Review with the local rubric | Medium |

## Shared IMS items

Shared IMS acceptance debt remains authoritative in
`docs/IMS-ACCEPTANCE-DEBT.md`. This EPC inventory references it rather than
duplicating unavailable 403/486/503, Rx sample, RTP ownership or model-execution
items.
