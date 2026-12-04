# Testing Policy

The repository foundation uses Python standard library validation only. The repository validator checks layout, required documentation, JSON syntax, placeholder Skill shape, naming, and accidental generated files. The tests parse schemas and fixture examples, verify the template layout, and invoke the validator.

The default validation path requires no third-party validator. The GitHub Actions workflow installs the bounded `jsonschema` dependency for Skills whose accepted contract requires runtime JSON Schema validation. When that dependency is unavailable locally, those Skills fall back to their documented structural checks and state the limitation in their published analysis. Schema syntax and structural fixture assumptions remain checked in every path.

Future executable or rule-driven Skills must ship focused fixtures and tests, including normal, malformed, and inconclusive evidence cases. Protocol/domain Skills must prove evidence-level handling and preserve source provenance.

The `sip` Protocol Skill validates three deterministic fixture families: stored PDML dissections, sanitized dissector-record JSONL and committed expected events. Its tests cover all reviewed request methods and response classes, UDP/TCP, IPv4/IPv6, decoder-delivered TCP reassembly metadata, same-frame message occurrences, malformed/truncated/incomplete classification, privacy redaction, capture-SHA-256 identity scoping (same filename with different capture content, a reused key, basename fallback, missing key and invalid scope), and CLI failure codes. Tests that require a live decoder use synthetic captures and skip cleanly when TShark or text2pcap is unavailable; no binary capture is tracked.

The SIP transaction tests cover RFC 3261 magic-cookie and legacy Via matching, response matching including the same-branch/different-sent-by `RESPONSE_ONLY` boundary, INVITE provisional/final branches, RFC 6026 Accepted-state projection, client/server non-2xx state semantics, fail-closed CANCEL and non-2xx ACK required-field eligibility with distinct missing and conflicting evidence, request-line/CSeq method contradictions, CANCEL outcome versus transaction termination, retransmission fingerprint completeness, UDP/TCP observation differences, out-of-order and partial captures, ambiguity, missing evidence, privacy redaction, strict transaction schema and cross-field validation, and deterministic output. Raw matching values are consumed only in memory; committed fixtures and expected transaction documents contain no subscriber identity or credential.

The SIP dialog tests cover capture-scoped Call-ID plus initiating-From-tag and response-To-tag identity, identical-identifier isolation across two captures, cross-capture BYE/ACK/UPDATE rejection, reused initial-transaction evidence, tagged provisional Early Dialog evidence, 100 Trying exclusion, 2xx Confirmed Dialog evidence, same-tag duplicate suppression, distinct forked branches, one-branch confirmation and failure isolation, 2xx ACK binding without Via-branch coupling, non-2xx ACK exclusion, in-dialog BYE/re-INVITE/UPDATE/INFO association in both directions, direction-specific CSeq gap assessment without cross-direction value merging, per-collection reference accounting including over-limit truncation, BYE lifecycle signaling versus established termination, mid-capture unbound observations, unsupported subscription usage, ambiguous and contradictory evidence, strict dialog schema and cross-field validation, deterministic replay and privacy redaction. Raw call identity and tags are consumed only in memory.

The unified `corenet-analyze` workflow tests cover the existing 5GC and EPC execution paths plus the bounded IMS adapter: SIP extraction execution, IMS Session and Registration mapping, optional Diameter Core/Cx-Dx execution, explicit and automatic IMS selection, SIP-only `SUSPECTED` attribution, Diameter-only and SDP/RTP-only non-selection, mixed 5GC/EPC/IMS selection, independent evidence inventories, component failure isolation, SIP no-plaintext behavior, partial extraction accounting, stale-run isolation, capture provenance rejection, output path safety, privacy and deterministic replay. External decoders and Domain CLIs are replaced by deterministic fakes or stage-level shims so the workflow contract is tested without a live network or a capture corpus.

The `sdp-rtp` RTP/RTCP tests supply structured packet fixtures and cover RTP fixed headers, tri-state padding/extension/marker evidence, static/dynamic payload types, sequence/timestamp boundaries, SSRC, multiple CSRCs, extension profile/length, padding, missing/invalid/truncated fields, RTP and RTCP version boundaries 0/1/2/3/4/255, payload privacy and deterministic replay; RTCP SR, RR, multiple report blocks, positive and negative signed cumulative loss, fraction lost, receiver-reported jitter, NTP/RTP timestamps, SDES CNAME and other item redaction, SDES declared/observed source-count consistency, missing SDES hierarchy, BYE source-count consistency, zero-source BYE, invalid BYE source identifiers, BYE reason redaction, compound ordering, multiple component identities, APP/RTPFB/PSFB/XR/unknown unsupported families, malformed lengths, invalid report-block binding and truncated compound packets. Workflow tests cover mixed-capture and duplicate-reference rejection, provenance mismatch, TShark unavailable/unsupported-field behavior, explicit decode-as, no port inference, TShark missing-flag distinction, protected-data leakage, absolute/path-form capture rejection, output collision, manifest include/exclude and contract-file consistency, existing SDP byte identity and deterministic JSON/report output.

The `rtp-stream` Protocol tests consume synthetic accepted `rtp-rtcp` artifacts and cover strict analysis/event-schema/parser/capture and source-artifact SHA-256 provenance, mixed capture and duplicate-reference rejection, frame identity consistency, event and completeness accounting; capture-scoped UDP-stream and SSRC grouping with cross-stream and cross-SSRC isolation, multiple payload types, optional endpoint ambiguity and no-key operation; RFC 3550 Appendix A.1 probation, two- and multi-packet sequential validation, 16-bit wrap and multiple-wrap handling, duplicate and out-of-order observations, bounded `MAX_DROPOUT` and `MAX_MISORDER` boundaries, unobserved sequence-number slots, reordered gap filling, confirmed and unconfirmed restart patterns and independent epochs; capture-boundary limitations with no leading, trailing or termination inference; eligibility of upstream `INCOMPLETE` evidence and exclusion of `INVALID`, `UNSUPPORTED` and `AMBIGUOUS` evidence; unassigned-packet conservation, bounded-output truncation accounting, strict schema and semantic validation, atomic output, collision protection, deterministic replay, report consistency and compatibility with the accepted upstream `sdp-rtp` fixtures. Fixtures are synthetic and sanitized.

The `sdp-rtp` SDP tests supply synthetic SDP bodies through the documented JSONL contract and cover valid single/multiple media, audio/video, IPv4/IPv6 connections, static/dynamic payloads, rtpmap, fmtp recognition, direction attributes, session versus media scope separation, RTCP/RTCP-MUX, BUNDLE reference resolution, missing mandatory fields, invalid ports and payload declarations, duplicate/contradictory attributes, malformed lines, mixed line endings, unknown attributes, unknown line types, truncation, oversized input, sensitive-field redaction, capture-provenance mismatch, reference integrity and deterministic replay. The parser publishes no raw SDP body, address, identity, ICE credential, fingerprint or key material.

The Diameter IMS Cx/Dx tests cover the six reviewed command families (UAR/UAA, SAR/SAA, LIR/LIA, MAR/MAA, RTR/RTA and PPR/PPA) over accepted Diameter Core events and transactions, Application-ID and Command Code preservation, reviewed AVP presence with canonical TS 29.229 names versus decoder aliases, repeated-occurrence counting, decoder-proven grouped structure versus explicit unproven grouping, protected Public-Identity/User-Data/SIP-authentication/keying AVPs, reviewed enumerated value publication, Cx Experimental-Result success 2001–2004, permanent failures 5001–5009/5011/5012, 2005 Void/Deprecated and 5010 Void/unassigned terminology, reserved success 2006–2020, reserved permanent-failure 5013–5020, TS 32.299-reserved 5021–5040 and unreviewed 2021/5999 numeric preservation, base versus 3GPP Experimental-Result namespace separation and conflicts, missing or wrong Vendor-ID fail-closed behaviour, wrong-Application-ID and unreviewed-command fail-closed behaviour, open/response-only/ambiguous transaction preservation, malformed result structures, missing transaction coverage, duplicate source and transaction identities, invalid transaction reference syntax, strict analysis schema, deterministic replay and privacy redaction. The Cx/Dx interface identity remains `UNPROVED`; no IMS registration or authentication verdict is produced.

The IMS registration Domain tests cover SIP REGISTER inventory, evidence-gated attempt grouping across 401/407 challenge-retry sequences, hop/procedure grouping that preserves attempt inventory, and authorized-request evidence kept separate from a proven retry, RFC 3261 binding-removal scope (valid wildcard `Contact: *` with `Expires: 0`, invalid wildcard combinations, Contact-scoped default and explicit zero expiration, per-Contact expiration precedence, `Expires: 0` without a Contact, mixed zero/positive Contacts, multiple Contacts with different explicit expirations and malformed expiration evidence), raw SIP wildcard-boundary integrity (sole wildcard, wildcard mixed with an ordinary Contact in one or several header fields, duplicate wildcard values in one or several fields, malformed wildcard token, truncated Contact and unresolved comma boundaries tested through the PDML producer and Registration Domain), per-transaction removal outcomes bound to the removal transaction's own final response with unrelated-2xx and missing-response negatives, retransmission de-duplication of removal claims, challenge-retry association with challenge-response-before-retry source ordering, authorization-precedes-challenge negatives, delayed responses, out-of-order frames, same-frame occurrence ordering, missing response references, incompatible CSeq, competing retries, capture-identity isolation and missing identity boundaries, initial/re-registration/refresh and de-registration evidence, negative SIP responses, 423 Min-Expires retries, multi-hop candidates, independent Diameter Cx/Dx observations, optional and invalid Diameter input, fail-closed cross-protocol association, source-local versus cross-source timeline ordering, bounded count conservation at the 256/512/64 limits, CLI destination collision protection, strict schema and semantic validation, deterministic replay and privacy redaction. Raw SIP identity, Contact URI and authentication values are consumed only in memory.

The IMS session Domain tests cover initial INVITE attempts with and without response, 100 Trying, tagged 180/183 Early Dialog evidence, 200 Confirmed Dialog evidence with and without 2xx ACK, negative final responses and non-2xx ACK, independent forked and multiple-2xx branches, mixed accepted/rejected branch outcomes, repeated provisional responses, CANCEL request/response/association and 487 INVITE sequence separation, ambiguous and unrelated CANCEL association, BYE 2xx/missing/negative release evidence, BYE without a dialog creator, re-INVITE and UPDATE retained as `NOT_INTERPRETED`, mid-capture observations, distinct initial INVITEs sharing one Call-ID, same-frame occurrence isolation, cross-capture and missing-reference rejection, duplicate transaction rejection, malformed events, zero-attempt valid captures, privacy leakage, bounded output conservation, strict schema and semantic validation, deterministic replay and committed expected-output comparison.

The `sdp-rtp` endpoint tests cover the versioned HMAC-SHA-256 endpoint construction (deterministic capture-scoped equality, different key/capture/port/family/address separation, unkeyed-hash rejection), owner-only 32-byte key loading with malformed/missing/permission failures, SDP session versus media connection inheritance, IPv4/IPv6, disabled/multicast/unspecified/link-local/domain-name/invalid/multiple-connection and unsupported-transport/port-count media, explicit RTCP and rtcp-mux non-interference, ICE unavailability, unresolved BUNDLE and bundle-only handling, duplicate/missing MID, RTP structured and TShark IPv4/IPv6 endpoint extraction, missing address/port/stream, multiple or encapsulated transport candidates, RTCP non-promotion, and no-key compatibility with the previous outputs. The `sdp-rtp-transport` Correlation tests cover exact unique source/destination and IPv4/IPv6 matches, BUNDLE shared transport, multiple streams, unrelated media sharing an endpoint, unresolved BUNDLE, stream endpoint-set conflicts, missing endpoint/stream evidence, ICE and NAT negatives, different key/capture rejection, duplicate references, media-index and source-reference integrity, SDP/RTP evidence-status filtering, count conservation, strict schema, privacy, deterministic atomic output, existing Protocol expected-output compatibility, and owner-only key generation with overwrite and repository-path refusal.

The `ims-media-session` Domain tests cover strict four-artifact analysis/schema/capture and SHA-256 provenance, wrong IMS Session/SDP/correlation hashes, capture and endpoint-context mismatches, absent endpoint context on both sides, duplicate attempt/branch/exchange/correlation references, invalid media-index/SDP/stream references, attempt and branch ownership, transaction/Dialog mismatches, historical termination and missing release evidence, initial offer without branch, initial INVITE without SDP, unusable initial SDP, provisional and unsupported in-dialog SDP, initial and late Offer/Answer, missing ACK, competing answers, unestablished exchanges, missing correlation records, matched/BUNDLE/ambiguous/insufficient/unmatched/out-of-scope preservation, source/destination direction, multi-media/multi-message/multi-branch/multi-attempt indivisible correlation records, shared initial offer across forks, unresolved BUNDLE, correlation truncation, unmatched stream preservation, privacy and temporal non-claims, strict schema, cross-field consistency, count conservation, duplicate output references, deterministic replay, invalid-input atomicity, output collision, report consistency and existing upstream compatibility.

The per-call IMS diagnostics tests cover logical-call identity integrity (nested multi-hop Via, distinct Call-ID/From-tag, differing CSeq with and without an accepted Dialog bridge, competing Via chains sharing a Call-ID, missing CSeq, missing Via branch, missing identity key, identical-stack repetition, B2BUA Call-ID change, shared transactions), media-ownership gates (offer/answer without an established Exchange, cross-call offer/answer, answer contamination across branches, matched endpoint without an Exchange, RTP without SDP, competing stream ownership, deleting one ownership reference), fail-closed RTCP call ownership (unique sender/reportee, all-ambiguous associations, unknown clock rate), RTP packet identity (independent-stream byte collisions, ambiguous encapsulated transport, truncated packets, no fabricated retransmission, count conservation), and the SIP outcome matrix (CANCEL-to-487 normal termination, 487 without an established CANCEL, 487 and 200 on different forks, conflicting finals in one branch, 403/404/486/503 negative outcomes without invented root causes, 407 challenge with and without an authorized retry, observed 408 versus absent response, 180 without final response, protocol violation requiring malformed-response evidence, multiple independent mixed-outcome calls, missing SDP Answer, missing RTP, capture-visibility limitation, no abnormal evidence, per-attempt last evidence, deterministic replay and privacy). Workflow tests additionally cover REGISTER challenge-retry and terminal-rejection summary counts. Unbound-response tests cover a unique compatible 403 candidate, multiple competing candidates, and the rule that an unbound response cannot create a transaction contradiction or override a bound positive outcome. Registration procedure tests cover multi-hop attempt views merging into one procedure without deleting attempts, higher CSeq without a challenge remaining a separate procedure, pre-challenge authorization not becoming a retry, and a true 401/retry/200 association forming one procedure. Fixtures are synthetic and sanitized.

The IMS media-signaling Domain tests cover exact capture-scoped SIP-to-SDP reference association, capture/frame/occurrence equality, SDP root and per-message provenance integrity (capture identity, capture SHA-256, source-reference components, `frame-<n>` consistency, counts and duplicate rejection), initial SDP state separation between proven absence, accepted, incomplete, invalid, unresolved and out-of-scope evidence, late-offer eligibility restricted to proven absence, accepted Dialog and branch identity gating with missing, ambiguous, conflicting and unowned branch evidence, independent forked branches without cross-branch answer assignment, provisional-versus-final SDP role ambiguity, SIP response type, status validity and INVITE CSeq validation, ACK request/CSeq and branch ownership, non-2xx and in-dialog SDP scope preservation, schema and semantic rejection of logically impossible established exchanges, bounded count conservation, privacy of JSON, report and error output, deterministic replay and committed expected-output byte comparison. Fixtures are synthetic and sanitized.

Logical-call grouping and RTP packet-identity tests cover nested versus unproven
Via-hop stacks, differing Call-ID and To-tag separation, byte-identical versus
header-signature duplicate classification, unavailable fingerprints, and
observation-count conservation. The capture path also verifies that a compound RTCP
packet preserves every decoder-visible component.

The offline IMS media workflow tests cover the application-level media pipeline without
a network: per-stage exit-code mapping and failure isolation, media-status
classification for success, missing SDP answer, insufficient evidence and failed
stages, capture-scoped owner-only key creation/reuse/permission rejection and
repository-path refusal, in-memory SIP body retention, hexadecimal decoder-body
decoding with length and non-SDP rejection, the `--with-media`, `--offline`,
`--expected-capture-sha256` and `--endpoint-key-file` CLI contract, bounded media
report rendering, and the absence of raw SDP, payload, key material or absolute
paths in media evidence. The `sdp-rtp-transport` tests additionally cover RTCP events
without a parser-version field and exact bidirectional mirror-pair matching with
conflict-stream exclusion. The SIP tests cover opt-in private body retention without
changing the published event. The IMS Registration tests cover capture-less Diameter
event references that must inherit the parent observation capture identity.

Per-call IMS diagnostic tests cover exact single-call evidence chains, cross-attempt SDP
contamination, shared RTP streams across independent calls, branch isolation and shared
attempt-level evidence, deterministic reordering, duplicate observation classes
(multi-vantage, duplicate packet, sequence-only, retransmission-not-established,
unresolved), temporal boundaries before/after 2XX and before/after BYE, RTCP SR/RR
report-block association statuses and receiver-reported jitter conversion rules,
per-attempt last-supported-evidence scoping, metamorphic removal of answers/RTCP,
privacy, and deterministic replay. Compound RTCP tests cover preservation of SR and
SDES components and report blocks from the decoder hierarchy.

Real-capture operational acceptance is performed locally against a pinned, privately
stored public IMS/VoLTE corpus. The local acceptance record contains the source
repository, immutable ref, source path, license, Git blob SHA-1, SHA-256, TShark
validation and observed protocol inventory. Raw captures, extracted SIP/SDP bodies,
subscriber identities and RTP payloads are never committed or uploaded to CI. CI
continues to use sanitized synthetic fixtures; synthetic CI success is reported
separately from real-capture acceptance. Offline execution is verified by running the
same command under an OS network-isolation boundary where available and comparing the
supported deterministic outcomes.

The offline IMS evidence review pack is tested by `tests/test_ims_review.py` with
synthetic sanitized run-dir artifacts and by `scripts/validate-ims-review.py`. The
suite covers source-frame navigation to an accepted event, unresolved missing and
cross-capture references, capture-identity artifact rejection, declared-artifact
SHA-256 mismatch rejection, duplicate event references, candidate versus established
registration retry publication, the unbound 403 observation with its exact
transaction-identity mismatch, bound 486/503 negative outcomes without invented busy or
overload attribution, a forked CANCEL/487 shown as normal termination, multiple
independent calls, conflicting identity, full-versus-truncated conservation, an absent
optional media stage, an empty SIP or registration inventory, deterministic replay,
report/JSON agreement, privacy of identities and credentials, and atomic output with
overwrite protection. The validator additionally checks the unified CLI exposes
`--review-pack`, the nine default pack files are produced including `rx-review.md`, an
optional `gx-review.md` is added only when accepted Gx evidence exists, an optional
`ims-epc-correlation-review.md` is added only when the cross-layer graph exists, and each
collection satisfies `produced = published + omitted`.

The `diameter-ims-rx` Protocol tests cover exact Rx Application-ID 16777236 identity,
the same command code under an unrelated Application-ID, unsupported Rx commands
preserved without invented semantics, unknown Application-ID preservation, matched and
open AAR/AAA, response-only AAA, ambiguous answers, RAR/RAA, ASR/ASA and STR/STA,
Command-Code and transport mismatch rejection, and missing Core transaction coverage.
AVP tests cover code plus Vendor-ID plus vendor-specific-flag matching, wrong Vendor-ID
rejection, Vendor-ID 13019 isolation as a separate namespace, decoder-proven
Media-Component-Description and Media-Sub-Component children, undecoded grouped AVPs,
truncation, repeated AVPs, unknown mandatory AVPs and sensitive-value redaction. Result
tests cover base 2001, a reviewed 3GPP Experimental-Result, valid dual-result
responses that are not conflicts, invalid and unreviewed result namespaces, duplicate
and missing result evidence, and header E-bit independence. Flow tests cover absent
endpoint keys, keyed capture-scoped endpoint references, and malformed Flow-Description
without publishing raw endpoints. `scripts/validate-diameter-ims-rx.py` checks the
standalone contract, schema, determinism and Core privacy compatibility.

The `diameter-gx` Protocol tests cover exact Gx Application-ID 16777238 identity, the same
command code under Gy, unknown Gx commands preserved without semantics, matched, open,
response-only and ambiguous transactions, retransmissions, Command-Code and
cross-capture rejection, and uncovered Gx events. Session tests cover initial/update/
termination lifecycle, update without initial, termination without an answer,
conflicting request numbers, multiple sessions and EVENT_REQUEST non-lifecycle
handling. PCC Rule tests cover dynamic definitions, predefined rule-name and base-name
references, removal instructions, status and failure reports, transaction success with
a rule-specific failure, reports without an observed installation, definition conflicts
and ambiguous ownership. AVP and QoS tests cover grouped and undecoded structure,
wrong-vendor rejection, QCI/ARP/GBR/MBR evidence, malformed Flow-Description and
sensitive-value redaction. Result tests cover base success and failure, unknown codes,
dual results and header E-bit independence. `scripts/validate-diameter-gx.py` checks the
standalone contract, schema, determinism, privacy and Diameter Core compatibility.

The IMS-EPC cross-layer tests in `tests/test_ims_epc_correlation.py` cover capture and
key-domain compatibility, cross-capture rejection, missing endpoint references,
direction-compatible flow compatibility as a distinct scope, explicit shared policy
context and unique-rule ownership, Linked EBI versus the assigned Bearer Context EBI,
invalid EBI, valid capture-local bearer identity, EBI reuse across transactions,
accepted-response generation linkage, rejection and unresolved outcomes, TFT mismatch
and unsupported TFT components, multiple rule candidates, accepted attribution
consumption, fail-closed and positive decoder-proven tunnel-to-RTP paths, RTP outside
the proven tunnel, multiple RTP streams, logical-call media ownership, claim-aware
rule-scoped and capture-level chains, missing-versus-negative boundary classification,
bilateral source/target frame provenance, schema version and migration metadata,
produced/published/omitted conservation, deterministic replay, privacy of raw endpoints
and identities, and a single authoritative Gx invocation in the integrated producer.
The GTP-U tests additionally cover keyed inner-flow projection, capture-scope changes,
missing-key `UNAVAILABLE` behavior and the absence of raw inner endpoints in the
summary. The GTPv2 dedicated-bearer tests assert that TFT packet filters are projected
without raw addresses, ports or masks and that missing key material yields no endpoint
reference.

The EPC Domain suite (`skills/domain/epc-procedures/tests`, 771 tests) covers EPS
Attach stages and deviations, S6a joint evidence, session control, default bearer,
dedicated-bearer control and attribution, S1-U observation, bearer lifecycle and
generation closure, session identity and release binding, release narrative and the
evidence audit. It enforces the corrected EBI domain: 5-15 is conventional, 1-4 is
`ITEM_IDENTITY_EXTENDED_UNQUALIFIED` and never establishes a bearer association,
closure candidate or generation without UE/MME capability evidence, and zero or an
out-of-domain value establishes nothing.
`scripts/validate-epc-agent-evaluation.py` checks the six-scenario EPC Agent-evaluation
pilot, its positive and negative structured assessments and the reused Level B
evaluator. `tests/test_epc_agent_evaluation.py` verifies corpus completeness and
deterministic discrimination and never claims model execution.
`scripts/validate-ims-epc-correlation.py` checks the versioned artifact contract, the
relationship-type schema enum, scope and proof-state behavior, EBI value-domain and
capability gating, claim-specific semantic witnesses, bilateral provenance,
claim status, conservation, determinism, privacy, cross-capture rejection, the positive
tunnel path, absence of unsupported transitive ownership, the review and CLI integration
markers, and the CI workflow entry. `tests/test_ims_epc_correlation.py` covers
conventional and extended EBI values, missing, unsupported and conflicting
capability evidence, invalid values above 15, semantic-witness negatives (shared SDP,
weak bridge, multiple Rx contexts, incompatible lifecycle, rejected bearer,
unqualified identity, missing provenance, candidate edge, reused item) and a positive
policy witness. `scripts/validate-offline-readiness.py` checks local
routing and references, knowledge sufficiency, runtime remote-dependency absence,
missing-input and missing-decoder behavior, and optionally performs network-isolated
execution in a Linux network namespace. `tests/test_offline_readiness.py` covers routing,
local explanations, runtime dependency scanning, missing prerequisites, intermediate
cleanup and the retention flag.

The VoLTE troubleshooting Skill is tested by
`skills/domain/volte-troubleshooting/tests/test_volte_troubleshooting.py`: package
contract, local reference resolution, deterministic context/review generation, schema
validation, missing cross-layer handling with standalone findings, evidence
availability, overwrite protection, privacy, post-cleanup usability, knowledge-only
mode, scenario corpus validation, rubric totals and deterministic good/bad assessment
evaluation. `scripts/validate-volte-troubleshooting.py` checks the Skill package,
routing, corpus, positive and negative fixture coverage, the assessment schema, the
adversarial manifest and the evaluator, and reports model-driven Agent execution as
`NOT_VERIFIED`. `tests/test_volte_agent_evaluation.py` exercises the Level B
deterministic evaluator: structured claims, assertion handling, negation, quotation,
conditionality, contradiction, keyword stuffing, invented evidence, unsafe
remediation and `REQUIRES_SEMANTIC_REVIEW`. `tests/agent-evaluation/` contains the
scenario corpus, evaluation and assessment schemas, rubric, 25 positive and 25
negative assessments and ten adversarial cases.

The Rx-to-SDP/RTP association tests in `tests/test_ims_rx_correlation.py` cover exact
flow-to-SDP endpoint matching and RTP source-stream association, endpoint mismatch,
multiple SDP candidates, independent multiple Rx flows, inactive-direction rejection,
restrictive SDP direction remaining a candidate, timestamp-proximity rejection, a
Session-Id/Call-ID false-match rejection, missing endpoint references, Rx without RTP,
RTP without Rx, cross-capture reference rejection and the rule that an Rx authorization
never infers bearer establishment. The Rx review tests in `tests/test_ims_rx_review.py`
cover `rx-review.md` generation, source-frame navigation, `NO_RX_OBSERVATIONS`
preservation, an unreadable Rx artifact that does not invalidate SIP evidence,
cross-capture artifact rejection, deterministic replay, JSON/Markdown agreement and
privacy of raw Session-Id, Subscription-Id and Flow-Description values. Workflow tests
cover an Rx application failure that preserves successful SIP and Cx/Dx inventories
and an empty Rx inventory that is not reported as a failed IMS analysis. Fixtures are
synthetic and sanitized.

## Golden Capture Differential Benchmark

The repository includes an empirical differential validation framework located in `benchmarks/golden-captures/`. This infrastructure exists outside the Skill architecture layers and evaluates automated Skill pipeline outputs against independent, standards-based packet baselines across public 5GC captures.

The benchmark enforces strict governance and privacy policies:
- **No binary captures in Git**: Binary capture formats (`.pcap`, `.pcapng`, `.cap`) are prohibited from being tracked in the repository.
- **External execution workspace**: Capture processing and raw event extraction execute exclusively in external temporary directories.
- **Hash-frozen independent baselines**: Standards-based human baselines are authored and hashed before running automated pipelines. The only baseline immutability proof is the canonical digest recorded as `human_baseline_sha256` in `differential.json`, which the benchmark validator recomputes and compares on every run. The optional `baseline_hash` field in older baselines is a legacy informational label, is not produced by the canonical hasher, is never verified, and must not be used as proof of immutability.
- **Forward-only baseline adjudication**: An authorized adjudication increments `baseline_revision`, cites the canonical hash of the baseline it replaces inside `revision_reason`, drops the unverified legacy label, and regenerates only the dependent sanitized records. Superseded baseline content is never rewritten in Git history, and the other frozen packet conclusions stay byte-identical.
- **Strict discrepancy attribution**: Failures are attributed to the lowest responsible layer (Protocol, Correlation, Domain, Domain coverage, Orchestration, Capture, Out of Scope) rather than falsely penalizing higher layers. `UNKNOWN` is recorded when the evidence does not identify a responsible layer, and `MULTIPLE` when several layers legitimately share the outcome, so no single-layer fault is invented.
- **Evidence-pipeline safety**: comparison eligibility is evaluated across six independent layers (baseline support, capture sufficiency, relevant Protocol extraction, relevant Domain reconstruction, Orchestration availability, semantic boundary comparison), and success at one layer never substitutes for missing evidence at the next. A healthy exact match requires a relevant Domain instance to have been produced and consumed with zero deviations; Protocol success with zero relevant Domain instances is reported as `DOMAIN_MODEL_GAP`, and a missing boundary caused by protocol extraction failure is reported as `PROTOCOL_COVERAGE_GAP`. Neither is an exact match.
- **Boundary semantics gate matching**: an abnormal boundary is an exact match only when analysis status, procedure family, procedure stage, protocol identity and abnormal-event identity are compatible in addition to the evidence anchor. Frame equality or a one- or two-frame delta never overrides a stage, protocol or abnormality disagreement, sanitizer placeholders count as unreported rather than as agreement, and unavailable semantic detail is reported as `NEEDS_ADJUDICATION` instead of being invented. Exact frames, observation windows and derived missing-evidence boundaries stay distinct.
- **Evidence-type-aware deviation classification**: sanitized per-Domain execution evidence carries a bounded `deviation_classification` block that separates candidate-eligible deviations, evidence limitations, supporting anomalies and unclassified deviation types, together with per-type counts for the types actually observed. Category semantics are shared with the accepted Orchestration contract by importing `ELIGIBLE_DEVIATION_TYPES`, `EVIDENCE_LIMITATION_TYPES` and `SUPPORTING_ANOMALY_TYPES` from the Orchestration model, so the benchmark never invents its own candidate-eligibility definition. The required count invariant is `total = candidate-eligible + evidence limitations + supporting anomalies + unclassified`, and an unknown deviation type is never silently treated as benign. When a baseline reports `NO_SUPPORTED_ABNORMAL_BOUNDARY_OBSERVED` and the pipeline reports `NO_ABNORMAL_BOUNDARY_OBSERVED`, a nonzero relevant Domain deviation count no longer forces adjudication by itself: if every deviation is proven non-candidate, the result is the bounded status `NO_ABNORMAL_BOUNDARY_AGREEMENT_WITH_NONCANDIDATE_EVIDENCE`, which reports only the absence of a supported abnormal boundary within the capture and the implemented procedure scope. That status is never counted as `EXACT_MATCH`, never asserts `SUCCESS`, `HEALTHY_NETWORK`, `END_TO_END_SUCCESS` or `SERVICE_PASSED`, and keeps the accuracy denominator unchanged. Candidate-eligible or unclassified deviations still require adjudication, and a summary that omits the classification metadata is never assumed to report zero candidate deviations.
- **Verified Orchestration evidence consumption**: a positive no-abnormal-boundary result (`EXACT_MATCH` on zero deviations, or `NO_ABNORMAL_BOUNDARY_AGREEMENT_WITH_NONCANDIDATE_EVIDENCE`) requires positively verified Orchestration consumption of the relevant Domain instances. The sanitized per-Case Orchestration record carries a bounded count-only map `consumed_domain_instance_counts`, keyed by benchmark Domain key and derived from the primary diagnostic group's `source_domain_instances[].source_domain` identities, which are mapped explicitly (`5gc-registration-mobility` -> `registration`, `5gc-pdu-session` -> `pdu_session`, `5gc-handover-mobility` -> `handover_mobility`). An identity the benchmark does not own is retained in `consumed_unmapped_source_domain_instance_count` and is never silently attributed to a known Domain. Counts must be non-negative integers whose sum plus the unmapped count equals `source_domain_instances_count`, and no consumed count may exceed the produced instance count. A diagnostic-group count is not consumption evidence, and an aggregate consumed-instance count does not identify the contributing Domain. Consumption is `AVAILABLE` only when every relevant Domain shows positive consumed-instance evidence and the selection and candidate metadata are internally consistent (`selection_status` positively reports the absence of an abnormal boundary, no `selected_boundary` is present, and both candidate counts are zero and agree). An established failure to consume is reported as `ORCHESTRATION_GAP`; missing or inconsistent metadata is reported as `NEEDS_ADJUDICATION` and is never read as consumption or as a proven Orchestration defect. Legacy summaries without the map stay readable and never authorize a positive match.
- **Domain coverage versus Domain failure**: a procedure family owned by no implemented Domain Skill is reported as `DOMAIN_COVERAGE_GAP` with `DOMAIN_COVERAGE` attribution and is excluded from the in-scope accuracy denominator, while `DOMAIN_MODEL_GAP` remains reserved for a failure of an implemented Domain model. Only relevant Domain keys are read, so an unrelated Domain instance never satisfies a missing relevant Domain.
- **Ambiguity is not a confirmed false positive**: candidate deviations that were emitted but never selected report `NEEDS_ADJUDICATION` with `MULTIPLE` attribution, together with what was emitted, what was not selected and that the ambiguity was preserved. A confirmed `FALSE_POSITIVE` requires evidence that the Skill emitted an unsupported abnormal conclusion.
- **Per-layer execution evidence**: sanitized summaries carry `domain_status` (per-Domain execution status, output presence, instance and deviation counts, bounded path-free first-stop reason) and a separate `orchestration_status`, so "produced by Domain" and "consumed by Orchestration" are never conflated in one counter.
- **Precise Protocol statuses**: `MISSING_MESSAGE_TYPE` means a record the Protocol Skill itself reports as supported exposed no message identity. Procedures a bounded Skill intentionally does not own yield `SUCCESS_WITH_UNSUPPORTED_SEMANTICS`, and security-protected payloads yield `SUCCESS_WITH_PROTECTED_PAYLOAD`; neither is an extractor failure.
- **Strict discrepancy attribution**: Failures are attributed to the lowest responsible layer (Protocol, Correlation, Domain, Orchestration, Capture, Out of Scope) rather than falsely penalizing higher layers. `UNKNOWN` is recorded when the evidence does not identify a responsible layer, and `MULTIPLE` when several layers legitimately share the outcome, so no single-layer fault is invented.

The benchmark is validated via:
```bash
python scripts/validate-golden-captures.py
python -m unittest discover -s benchmarks/golden-captures/tests -p 'test_*.py' -v
```
