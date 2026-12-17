# Unified Core-Network PCAP Analysis Workflow

`scripts/corenet-analyze.py` is one executable entry point for mobile core-network
signaling analysis. It runs the accepted Protocol, Correlation, Domain and
Orchestration Skills for a capture and writes a domain-neutral JSON report and a
readable text report.

The workflow is an application-level execution entry point. It is not a Skill layer,
it owns no telecom protocol or procedure semantics, and it does not score the Golden
Capture benchmark. It executes real 5GC analysis, bounded EPC EPS Attach procedure
evidence analysis, and bounded IMS analysis through the accepted SIP, Diameter IMS Cx/Dx,
Diameter IMS Rx, Diameter Gx, IMS Registration and IMS Session components. It also provides an opt-in offline IMS
media mode that composes accepted SDP, RTP/RTCP, RTP source-stream, SDP/RTP
transport-correlation and IMS media-session Skills. IMS technology attribution remains
`SUSPECTED` when only SIP is observed; automatic selection executes the bounded IMS
evidence path without upgrading that attribution.

## Review replay path isolation

Review Pack Mode B invokes the unified EPC CLI with sibling `scratch/` and
`cli-output/` directories inside one fresh invocation namespace. Work and output
directories never contain one another; the unified CLI path-safety guard remains
authoritative.

## 1. Prerequisites

| Requirement | Detail |
| --- | --- |
| Python | 3.12 or newer, standard library only. The workflow has no third-party dependency. |
| TShark | Required for capture reading. Any TShark release that decodes NGAP, NAS-5GS, PFCP, GTP-U and HTTP/2 works. The Golden Capture benchmark separately pins TShark 4.7.1 for its frozen corpus. |
| Repository checkout | The workflow executes the Skills in this checkout, so run it from the repository or pass absolute paths to the script. |

Install TShark on Ubuntu 24.04:

```bash
sudo apt-get update
sudo apt-get install -y tshark
tshark --version
```

`docs/DEVELOPMENT-UBUNTU.md` documents the wider development environment, including
`./scripts/dev.sh doctor`.

## 2. Supported inputs

- Classic PCAP (`*.pcap`, `*.cap`).
- PCAPNG (`*.pcapng`).
- Any link type TShark can decode.

The file must start with a recognised capture container signature. A file that is not
a PCAP or PCAPNG container is rejected before any decoding is attempted.

## 3. Commands

Analyze a 5GC capture explicitly:

```bash
python3 scripts/corenet-analyze.py \
  --capture /data/captures/registration.pcap \
  --domains 5gc \
  --work-dir /tmp/corenet-work \
  --output-dir /tmp/corenet-output
```

Let the workflow choose the domain from observed evidence:

```bash
python3 scripts/corenet-analyze.py \
  --capture /data/captures/core-network.pcapng \
  --domains auto \
  --work-dir /tmp/corenet-work \
  --output-dir /tmp/corenet-output
```

Analyze an IMS capture explicitly:

```bash
python3 scripts/corenet-analyze.py \
  --capture /path/to/ims-capture.pcapng \
  --domains ims \
  --work-dir /path/to/external-work \
  --output-dir /path/to/external-output
```

Run the complete offline IMS media chain, optionally pinning the capture:

```bash
python3 scripts/corenet-analyze.py \
  --capture /private/local/ims/volte.pcapng \
  --domains ims \
  --with-media \
  --offline \
  --expected-capture-sha256 <64-lowercase-hex> \
  --work-dir /private/local/ims-work \
  --output-dir /private/local/ims-results
```

Let automatic selection execute the bounded IMS path when SIP is observed:

```bash
python3 scripts/corenet-analyze.py \
  --capture /path/to/ims-capture.pcapng \
  --domains auto \
  --work-dir /path/to/external-work \
  --output-dir /path/to/external-output
```

Request several domains at once:

```bash
python3 scripts/corenet-analyze.py \
  --capture /data/captures/mixed-core.pcap \
  --domains 5gc,epc,ims \
  --work-dir /tmp/corenet-work \
  --output-dir /tmp/corenet-output
```

| Option | Meaning |
| --- | --- |
| `--capture PATH` | Input capture. Required. |
| `--domains SPEC` | `auto`, `5gc`, `epc`, `ims`, or a comma-separated list. Default `auto`. |
| `--work-dir PATH` | Scratch directory for intermediate extraction artifacts. Must be outside the repository and must not overlap the output directory. |
| `--output-dir PATH` | Destination for `analysis.json` and `report.txt`. Must not be inside `benchmarks/golden-captures/` and must not contain, or be contained by, the work directory. |
| `--with-media` | Run the bounded IMS SDP/RTP/IMS media pipeline after IMS signaling. Requires an executable IMS path. |
| `--review-pack` | Publish an offline IMS evidence review package under `<output-dir>/ims-review/` from the accepted IMS artifacts of this run. Requires an executed IMS domain; the flag is opt-in and does not change the analysis when absent. |
| `--offline` | Assert that the analysis path needs no external network service. Git push and CI are outside this boundary. |
| `--keep-sensitive-intermediates` | Retain raw protocol, SIP/SDP and media intermediates under the work directory with owner-only permissions. By default they are removed after the final reports and review pack are published. |
| `--troubleshooting-pack` | Render an offline VoLTE troubleshooting context and review under `<output-dir>/volte-troubleshooting/` from the final analysis, the retained cross-layer artifact when present and available standalone IMS/EPC evidence. It works after default intermediate cleanup and after a missing cross-layer artifact. |
| `--endpoint-key-file PATH` | Optional owner-only 32-byte HMAC key for capture-scoped SDP/RTP endpoint references. Without it, a capture-scoped key is created under `~/.local/share/corenet-skill/endpoint-keys/`. |
| `--expected-capture-sha256 HEX` | Optional capture pin. A mismatch fails before analysis and is never silently replaced. |
| `--force` | Replace an existing `analysis.json` and `report.txt` pair. It never deletes work directories. |
| `--help` | Full usage text, including exit codes. |

## 4. Automatic domain detection

`--domains auto` inspects observed dissector evidence from the capture, never the
file name or a scenario description, and assigns one detection status per domain:

| Status | Meaning |
| --- | --- |
| `CONFIRMED` | Domain-specific access signaling was observed. |
| `SUSPECTED` | Only evidence that is typical for the domain was observed, without proving it. |
| `AMBIGUOUS` | Only protocols shared by several technology domains were observed. |
| `NOT_OBSERVED` | No relevant protocol evidence was observed. |

Detection rules in force:

- NGAP or NAS-5GS confirms 5GC, because both are 5GC access signaling.
- PFCP or SBI/HTTP2 without N1/N2 access signaling only makes 5GC `SUSPECTED`; PFCP
  alone does not prove a capture belongs to 5GC.
- GTP-U alone is `AMBIGUOUS`, because 5GC and EPC share it.
- S1AP, NAS-EPS or GTPv2-C confirms EPC.
- SIP, SDP or RTP only makes IMS `SUSPECTED`; SIP traffic alone does not prove an IMS
  registration or an IMS session.
- Diameter is cross-domain and never confirms EPC or IMS on its own.
- Mixed traffic is never collapsed into one domain: every domain with confirmed
  evidence is reported separately.

`auto` selects every `CONFIRMED` implemented domain. SIP observation additionally
makes the bounded IMS evidence path eligible for automatic execution while IMS
technology attribution remains `SUSPECTED`. SDP/RTP-only evidence and Diameter-only
evidence do not make IMS eligible for automatic execution. If nothing is selected, the
run reports `INSUFFICIENT_EVIDENCE` with the observed ambiguity recorded as a
limitation.

Explicit selection is always honoured as written. `--domains ims` executes every
available IMS component even when the capture has incomplete or limited evidence.

An explicit request is always honoured as written: `--domains 5gc` runs the 5GC
analysis even when detection is not confirmed, and the report records the detection
status alongside the execution result.

## 5. Outputs

| File | Content |
| --- | --- |
| `analysis.json` | Machine-readable report envelope: capture identity, toolchain, requested domains, observed protocols, per-domain results, diagnostic subjects, overall status, limitations. |
| `report.txt` | Human-readable companion report with the same evidence, in stable evidence-safe language. |
| `analysis.failure.json` | Written only when a run fails while an earlier `analysis.json` already exists. It records the failed attempt so a stale successful report is never mistaken for the current result. |

Intermediate artifacts stay in `--work-dir`. Every 5GC run creates its own scratch
directory under `<work-dir>/5gc/runs/<run-id>/`; EPC and IMS runs use their own
domain-scoped run directories. The IMS run directory contains the SIP event,
transaction, dialog and trace artifacts, optional Diameter Core, Cx/Dx and Rx artifacts,
and the IMS Registration and IMS Session analysis and report artifacts. The Rx analyzer
writes `diameter-ims-rx-analysis.json` and `diameter-ims-rx-timeline.txt`; the two
Diameter IMS application analyses are independent and neither rewrites the other. When
Diameter Core evidence is available, the Gx analyzer additionally writes
`diameter-gx-analysis.json` and `diameter-gx-timeline.txt`; the Gx producer runs once
per analysis run even when both EPC and IMS observe the same Diameter traffic. With
`--with-media`, a `media/` subdirectory additionally contains the SDP Analysis,
IMS Media Signaling, RTP/RTCP Analysis, RTP source-stream Analysis, SDP/RTP
transport-correlation, IMS media-session and per-call diagnostic artifacts. No raw
SIP/SDP body or HMAC key is written there. An
interrupted or failed run can never be read as fresh evidence from an earlier one, and
nothing is deleted to achieve that. The work directory is scratch data and may be removed by the operator
between runs.

The JSON envelope contains:

```text
report_schema_version  1.2; additive IMS fields remain compatible with 1.1 consumers
capture                 name, sha256, size, frame count, observed time range
toolchain               analyzer version, repository revision, python and decoder versions,
                        executed protocol extractors, executed Domain analyzers, orchestration status
requested_domains
observed_protocols
domain_capabilities     the three declared domains, their availability and execution status
domain_results          one record per requested domain
overall_execution_status
limitations
interpretation          explicit statements bounding what the report does and does not establish
```

Each `domain_results` record carries `domain`, `implementation_status`,
`execution_status`, `detection`, `protocol_evidence`, `procedure_summaries`,
`diagnostic_groups`, `diagnostic_subjects`, `first_abnormal_boundary`,
`evidence_limitations`, `additional_evidence_needed` and `degradation`. An IMS result
additionally publishes `ims_evidence` with the SIP and Diameter extraction statuses,
SIP Event/Transaction/Dialog counts, Cx/Dx observation count, Rx analysis status,
Rx observation and flow counts, Registration analysis status and attempt count, Session analysis status and attempt count, Early/Confirmed
Dialog counts, CANCEL and BYE release observation counts. When media execution is
requested it also publishes `ims_evidence.media` with the media status, per-stage
statuses, SDP counts and media types, offer/answer exchange counts, RTP/RTCP counts,
RTP source-stream sequence evidence, SDP/RTP match counts, IMS media associations,
diagnostics and artifact SHA-256 values. A domain that could not be
analyzed still appears in the list; it is never silently dropped.

## 6. Execution statuses and exit codes

Execution statuses describe the workflow, not the network:

| Status | Meaning |
| --- | --- |
| `COMPLETED` | Every requested implemented domain completed cleanly: all observed-protocol extractors succeeded, every Domain ran or was legitimately skipped, and Orchestration ran. |
| `PARTIAL` | Usable evidence exists, but at least one required component failed or one requested domain is unsupported. The report names every failed component. |
| `UNSUPPORTED` | No requested domain is executable in this repository. |
| `INSUFFICIENT_EVIDENCE` | Processing ran but no procedure instance was reconstructed from the evidence. |
| `FAILED` | No trustworthy usable result: malformed input, missing decoder, required extraction failure without any Domain result, Domain failure without any result, adapter failure, unsafe path, refused overwrite, or invalid arguments. |

| Exit code | Condition |
| --- | --- |
| `0` | `COMPLETED` or `PARTIAL`. |
| `2` | `UNSUPPORTED`. |
| `3` | `INSUFFICIENT_EVIDENCE`. |
| `4` | `FAILED`. |
Media execution publishes a separate status vocabulary:

| Media status | Meaning |
| --- | --- |
| `SUCCESS` | Every requested media stage executed and at least one SDP/RTP association plus established IMS media evidence was observed. |
| `PARTIAL` | Usable media evidence exists, but a requested stage or expected observation is missing (for example no SDP answer, no matched endpoint, or a failed optional stage). The report names the reason. |
| `INSUFFICIENT_EVIDENCE` | Media processing ran but the capture exposes no usable SDP/RTP/IMS media association evidence. This is not a media failure verdict. |
| `UNSUPPORTED` | The requested media path cannot run because the required SIP/IMS Session or decoder evidence is unavailable. |
| `FAILED` | A required media stage failed without usable independent evidence. |

With `--with-media`, an overall `COMPLETED` is never published when the media result is
not `SUCCESS`; the run becomes at most `PARTIAL` and names the media limitation. A
failed RTP stage does not erase valid SIP/SDP evidence.

### Required versus optional components

An extractor failure is judged against what the capture actually contained:

- If the protocol the extractor owns was observed in the capture, its failure is a
  **required** failure: procedure evidence for that protocol is lost.
- If the protocol was never observed, its failure is **optional** and loses nothing.

A required failure can never be hidden behind another Domain's success. When a Domain
still produced usable evidence the run is `PARTIAL` and the lost protocol is named in
`degradation`. When no Domain produced a result, the run is `FAILED` with
`EXTRACTION_FAILED`.

An orchestration failure is never reported as completed boundary localization: the
run becomes `PARTIAL` with `ORCHESTRATION_FAILED`, `first_abnormal_boundary` is null,
and the limitation is stated in the report.

A security-protected payload is not an extractor failure. It bounds interpretation,
and the report says so.

### IMS media execution mode

`--with-media` executes the accepted Skills in this dependency order:

1. SIP Event extraction (existing IMS path).
2. SIP Transaction and Dialog analysis.
3. IMS Session analysis.
4. Private SIP-to-SDP extraction adapter.
5. SDP Analysis.
6. IMS Media Signaling.
7. RTP/RTCP Analysis.
8. RTP source-stream reconstruction.
9. SDP/RTP transport correlation.
10. IMS media-session composition.
11. Unified media evidence in `analysis.json` and `report.txt`.

The adapter reuses the accepted SIP decoder and SDP parser. It retains raw bodies only
in memory, binds each SDP message to the exact SIP Event source reference, capture
identity, frame number and occurrence, rejects incomplete or ambiguous associations,
and publishes only SDP Analysis. It creates no plaintext body file and never publishes
raw SDP.

One capture-scoped, owner-only 32-byte HMAC key is created or reused for the capture
and supplied to both SDP and RTP processing, so endpoint references are comparable.
The key is not written to JSON, reports, logs or Git; only an opaque endpoint-context
reference and key status are published. `--endpoint-key-file` allows controlled reuse
for a pinned case. If the key cannot be created or validated, media matching is
reported as unavailable rather than inventing endpoint equality.

The media path uses TShark only as the local dissector. It makes no network request:
no search engine, remote AI inference, cloud packet analysis, online protocol analyzer,
remote telemetry or online diagnosis. `--offline` asserts this boundary. When OS-level
isolation is available, run the same command under `unshare -n` and compare supported
deterministic outcomes.

GTP-encapsulated RTP is accepted when the decoder exposes exactly one unambiguous
inner transport pair that is not the GTP-U port. Mixed direct/encapsulated duplicate
observations may leave some packets without endpoint evidence; a unique unambiguous
subset can still establish the stream endpoint pair, and the coverage limitation is
published. Bidirectional RTP is matched as an exact mirror pair of UDP streams; a
conflicting multi-endpoint stream is not used as a candidate and the ambiguity remains
visible. RTCP components are associated only by exact capture-scoped UDP stream and SSRC reference; ambiguous or unbound components remain explicit.

### Diameter IMS Rx media authorization

When accepted Diameter Core events and transactions are available, the IMS path runs
`skills/protocol/diameter-ims-rx` independently of Cx/Dx. The Rx analyzer requires the
exact Rx Application-ID 16777236 and publishes only the reviewed AAR/AAA, RAR/RAA,
ASR/ASA and STR/STA command families. It consumes Core transaction evidence rather than
re-implementing Diameter parsing or Request/Answer correlation.

The published evidence keeps the Diameter header error flag, base Result-Code, 3GPP
Experimental-Result, application result and transaction status independent. A response
with both a base Result-Code and a 3GPP Experimental-Result is not automatically a
contradiction. Media-Component-Description and Media-Sub-Component structure is
published only where the Core decoder proves the child relationship; an undecoded
grouped AVP is reported as structure-not-proven rather than reconstructed from AVP
order.

Flow-Description values are inspected internally for association. Public artifacts
contain only capture-scoped HMAC endpoint references and flow numbers; raw endpoint
addresses, Session-Id, Subscription-Id and Codec-Data are never published. Codec-Data
is presence-only. Rx flow evidence may be associated with an accepted SDP media
section only through exact capture-scoped endpoint equality and a unique candidate.
RTP association reuses accepted SDP/RTP transport correlation and RTP source-stream
references. The report distinguishes `RX_AUTHORIZATION_REPORTED`, `RTP_FLOW_OBSERVED` and
`MEDIA_FLOW_ASSOCIATION_ESTABLISHED`; a successful Rx answer never proves dedicated
bearer establishment, and `BEARER_ESTABLISHMENT_NOT_PROVEN` is published unless an
independent accepted artifact establishes it.

### Diameter Gx policy control and PCC rules

The same accepted Diameter Core events and transactions feed
`skills/protocol/diameter-gx` independently of Rx and Cx/Dx. Gx requires Application-ID
16777238 and publishes only the reviewed CCR/CCA (272) and RAR/RAA (258) command
families. Command-Code 272 under Gy or another application is ignored, and an unknown
Gx command remains visible without lifecycle semantics.

The Gx analysis publishes capture-local IP-CAN session observations, CC-Request-Type and
CC-Request-Number evidence, Charging-Rule-Install/Remove instructions, dynamic
Charging-Rule-Definition and predefined rule-name/base-name references,
Charging-Rule-Report status and failure evidence, capture-local rule history, and
reviewed QoS/Flow-Information projection. Rule names and Flow-Description values are
reduced to capture-scoped HMAC references; Session-Id, Subscription-Id and rule-name
values are never published. A rule instruction is not rule enforcement, a 2xxx response
is not dedicated-bearer or user-plane success, and every observation publishes
`RULE_ENFORCEMENT_NOT_PROVEN`, `BEARER_ESTABLISHMENT_NOT_PROVEN` and
`MEDIA_DELIVERY_NOT_PROVEN`. Rx-to-Gx, Gx-to-GTPv2-C and Gx-to-RTP relationships are
produced only by the bounded cross-layer producer described below; the Gx Skill itself
publishes no ownership conclusion.

### IMS-EPC cross-layer evidence graph

`scripts/ims_epc_correlation.py` runs once after the requested EPC and IMS domains have
completed. It consumes the accepted artifacts of this invocation only, including the one
authoritative `diameter-gx-analysis.json` from the shared Gx cache, and writes
`<work-dir>/ims-epc-correlation/runs/<run>/ims-epc-correlation-analysis.json` plus a
text report. The artifact is published in `analysis.json` as `ims_epc_correlation` with
its path, relationship counts and per-family status counts. It never decodes a packet,
re-runs a protocol component or rewrites an upstream conclusion.

Supported relationship families:

| Family | Scope | Established when | Never implies |
| --- | --- | --- | --- |
| `IMS_LOGICAL_CALL_TO_SDP_MEDIA` | `LOGICAL_CALL_MEDIA` | The accepted logical-call context owns an accepted SDP media section. | RTP delivery, call success. |
| `RX_MEDIA_FLOW_TO_SDP_MEDIA` | `MEDIA_OBSERVATION` | The accepted Rx association matches exactly one SDP media candidate. | SDP ownership, IMS identity, delivery. |
| `RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY` | `FLOW_COMPATIBILITY` | Same capture/key domain, exact endpoint-reference pair, equal protocol and direction-compatible (`in`->UPLINK, `out`->DOWNLINK per TS 29.214 clause 5.3.8) unique Gx flow. | Shared policy context, ownership, PCRF causation. |
| `RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT` | `FLOW_COMPATIBILITY` | Flow compatibility plus an equal explicit capture-local policy-context reference on both sides. | Policy ownership, PCRF decision. |
| `RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP` | `FLOW_COMPATIBILITY` | Shared context plus exactly one Gx rule installed at the flow frame. | Rule enforcement, delivery. |
| `PCC_RULE_TO_BEARER_PROCEDURE_ITEM` | `BEARER_PROCEDURE_ITEM` | Direction-compatible TFT packet-filter to Gx-flow correspondence; QoS is supporting evidence. | Dedicated bearer identity, acceptance, generation, enforcement. |
| `PCC_RULE_TO_PDN_CONTEXT` | `PDN_CONTEXT` | The procedure item is established and a Linked EBI is observed. | The Linked EBI is the requested dedicated bearer. |
| `PCC_RULE_TO_EPS_BEARER_IDENTITY` | `EPS_BEARER_IDENTITY` | A qualified Bearer Context EBI and a unique rule. 0 is unassigned, 5-15 are conventional, 1-4 require applicable UE/MME capability evidence, and above 15 is invalid. | Global EBI uniqueness, generation, acceptance. |
| `PCC_RULE_TO_EPS_BEARER_GENERATION` | `EPS_BEARER_GENERATION` | Accepted transaction, RESPONSE-side interface-1 F-TEID and a matching lifecycle generation. | Delivery, enforcement. |
| `EPS_BEARER_TO_CONTROL_SESSION_CONTEXT`, `EPS_BEARER_TO_ERAB`, `ERAB_TO_NAS_EPS_BEARER` | `ACCESS_BEARER` | Re-published from the accepted EPC attribution artifact only. | ERAB establishment, NAS activation. |
| `EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION` | `TUNNEL_GENERATION` | An accepted transaction advertises an F-TEID that matches a lifecycle generation. | Tunnel establishment/release, delivery. |
| `GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM` | `MEDIA_OBSERVATION` | Generation-scoped S1-U observation, matching GTP-U stream, decoder-proven inner UDP flow, unique accepted RTP source stream and compatible observation window. | RTP delivery, two-way audio, call success. |

Every relationship publishes `ESTABLISHED`, `CANDIDATE`, `AMBIGUOUS`,
`INSUFFICIENT_EVIDENCE`, `CONTRADICTORY_EVIDENCE`, `NOT_OBSERVED`, `NOT_APPLICABLE`,
`UNSUPPORTED` or `INVALID_SOURCE`, with a relationship scope, proof requirements,
candidate references, separate source and target frames, source and target evidence
references, lifecycle scope, observed outcome, causal attribution and unsupported
conclusions. An `ESTABLISHED` relationship requires bilateral frame provenance; a
one-sided frame downgrades it to `INSUFFICIENT_EVIDENCE` with reason
`BILATERAL_SOURCE_FRAME_PROVENANCE_INCOMPLETE`. Chains are claim-aware: a rule-scoped
claim requires only the procedure-item family, while the capture-level claim requires
every media, policy, identity, generation and tunnel family. A connected component is
not sufficient: the claim is `PROVEN` only when a semantic witness confirms the
business root type, entity types and relationship scopes, direction, capture identity
domain, lifecycle compatibility, bilateral provenance and the absence of contradiction
or promoted transitive ownership. Otherwise it stays `PARTIAL` or `INSUFFICIENT`. No
weaker edge is promoted through transitive
inference. Missing evidence is never reported as network failure, and
produced/published/omitted counts are conserved.

GTPv2-C TFT packet filters are decoded by the `gtpv2` Protocol Skill only when an
owner-only endpoint key and the capture SHA-256 are supplied; filters are projected as
capture-scoped keyed endpoint references. The same projection keys Diameter Core
Session-Id and rule-name intermediates. GTP-U inner flows are projected from structured
inner-packet evidence only; TShark cannot safely supply inner addresses. Unsupported
component types, non-full masks, port ranges, unsupported protocols and missing key
material fail closed, and raw addresses, ports and filters are never published. The EPC
review CLI accepts the same accepted Gx and cross-layer artifacts via `--gx-analysis` and
`--cross-layer-analysis`, and the IMS review pack publishes
`ims-epc-correlation-review.md` when the graph exists.

Raw protocol and media intermediates are owner-only (0700 directories, 0600 files on
POSIX) and are removed after the final reports and review pack are published. Pass
`--keep-sensitive-intermediates` to retain them deliberately. Windows and SMB shares
cannot enforce POSIX modes; the workflow reports that limitation instead of claiming it.

The artifact is `ims-epc-correlation` schema `2.0.0`. `schema_compatibility` maps the
superseded `RX_MEDIA_FLOW_TO_GX_PCC_FLOW` and `EPS_BEARER_TO_GX_PCC_RULE` names to the
compatibility-only and procedure-item-only scopes; a previous established value must not
be reinterpreted as policy ownership, bearer identity or bearer generation.

Offline operation is governed by [OFFLINE-AGENT.md](OFFLINE-AGENT.md), routed by
[offline-routing.json](offline-routing.json) and explained locally in
[IMS-EPC-EVIDENCE-KNOWLEDGE.md](IMS-EPC-EVIDENCE-KNOWLEDGE.md).

### VoLTE troubleshooting pack

`skills/domain/volte-troubleshooting` is a Domain-layer, evidence-consuming Skill.
With `--troubleshooting-pack`, the workflow writes:

- `<output-dir>/volte-troubleshooting/volte-troubleshooting-context.json`
- `<output-dir>/volte-troubleshooting/volte-troubleshooting-review.md`

The context contains scenario candidates, boundary findings with source frames,
established claims, missing proof, explicit evidence availability, local read-only
checks, unsupported conclusions and local reference paths. It consumes
`analysis.json`, any retained cross-layer artifact and available standalone IMS/EPC
evidence, so it remains usable after default sensitive intermediate cleanup and
after a missing cross-layer artifact. It does not decode packets, assert a root
cause, or claim media delivery, audio quality, enforcement or call success. The same
Skill supports knowledge-only and evidence-assisted use without a capture.

An Rx application with no reviewed observations publishes `NO_RX_OBSERVATIONS`; it is
not a failed IMS analysis. An Rx extraction or application failure is reported in its
own stage status and never discards successful SIP, Cx/Dx or media evidence.

### Per-call and per-branch diagnostics

The workflow also writes `<run-dir>/media/ims-call-diagnostics.json` and publishes the
same bounded evidence in `ims_evidence.media` and `report.txt`. Every accepted IMS
Session Attempt and Dialog Branch receives its own evidence-coverage status:

- `EVIDENCE_CHAIN_SUPPORTED`
- `SIGNALING_ONLY`
- `MEDIA_TRANSPORT_OBSERVED`
- `PARTIAL_EVIDENCE`
- `AMBIGUOUS_OWNERSHIP`
- `INSUFFICIENT_EVIDENCE`
- `UNSUPPORTED_PROCEDURE`

These statuses describe evidence coverage, not voice delivery. A capture-wide media
result is never substituted for a call's status. The media summary publishes the
number of attempts with supported evidence, partial evidence, ambiguous ownership,
no media evidence and unsupported procedures, and `all_attempts_supported`.

Cross-attempt and cross-branch ownership is rejected unless the exact accepted SDP
message references, attempts, branches and RTP stream references all agree. A
correlation that mixes SDP messages from multiple attempts or an unowned SDP message
is not per-call ownership. A stream referenced by more than one attempt or branch is
published as shared and remains ambiguous. Time proximity is never used to establish
ownership. A capture-wide media status of `SUCCESS` may still produce media
`PARTIAL` when per-call ownership is not uniformly supported.

### Logical IMS call groups

The diagnostics artifact also publishes `logical_calls`. SIP event identity is
compared only through capture-scoped keyed HMAC references for Call-ID, From-tag,
To-tag, CSeq and each Via branch, scoped by the capture SHA-256 when it is available.
Initial INVITE attempts are grouped only when the identity references agree, the
request method and CSeq method are confirmed, and a single coherent Via-hop stack is
nested. Identical Via stacks remain `REPEATED_OBSERVATION_ONLY`; a differing To-tag
keeps Dialog or fork branches separate; a Call-ID change without an independent bridge
remains `UNRESOLVED_IDENTITY`; two competing Via chains remain `AMBIGUOUS_MULTI_HOP`;
and differing CSeq initial INVITEs are preserved as distinct attempts unless an
accepted Dialog bridge proves the in-dialog relationship. Every published accepted
event must be reachable from an accepted transaction or Dialog context; same-family
events that are not reachable stay visible as unbound evidence.

Each logical call publishes its member attempts, SIP transactions, Dialog branches,
accepted SDP exchanges, repeated same-dialog SDP observations, candidate RTP
transports, source streams, temporal constraint, RTCP evidence and ownership status.
`LOGICAL_CALL_MEDIA_OWNED` requires an accepted grouping, an accepted Dialog branch
where branch ownership is claimed, an accepted IMS Media Signaling Exchange in
`ESTABLISHED` state, offer/answer references inside the accepted logical-call context,
media sections that resolve to that Exchange, a matched SDP/RTP transport correlation,
uniquely owned RTP source streams, no competing logical-call owner and no unbound SDP
observation. A missing established Exchange yields `INSUFFICIENT_EVIDENCE`; competing
owners yield `AMBIGUOUS_OWNERSHIP`; an unsupported procedure yields
`UNSUPPORTED_PROCEDURE`. An observed Offer and a separately observed Answer are never
sufficient. Attempt and branch statuses remain independent; logical ownership is never
copied down into an ambiguous attempt or branch.

RTP duplicate identity uses complete RTP packet bytes through a capture-scoped keyed
HMAC. Observations are classified from exact packet identity and capture-view
metadata:

- `MULTI_VANTAGE_SUPPORTED`: byte-identical packets in the same source stream with a
  compatible inner transport path and differing capture-view metadata.
- `MULTI_VANTAGE_CONSISTENT`: differing capture-view metadata without a proven inner
  transport relationship, or capture-view consistency where byte identity is
  unavailable.
- `RTP_PACKET_BYTES_IDENTICAL`: byte-identical observations in the same capture view,
  or byte identity whose multi-vantage explanation is unconfirmed. Byte-identical
  packets in independent streams are counted as a cross-stream collision and are never
  collapsed into one physical observation.
- `RTP_HEADER_SIGNATURE_MATCH`: same header tuple with different packet bytes.
- `DUPLICATE_SEQUENCE_OBSERVED`: repeated sequence number without exact packet identity.
- `PACKET_IDENTITY_UNRESOLVED`: byte identity or transport path could not be established.

No classification establishes retransmission, network packet loss or capture topology.

Bounded temporal evidence uses SIP observation boundaries (INVITE, final 2xx, ACK, BYE,
BYE response). It publishes first/last SIP and RTP frames, ordering, and one of
`RTP_OBSERVED_BEFORE_INVITE_2XX`, `RTP_OBSERVED_AFTER_INVITE_2XX`,
`RTP_OBSERVED_BEFORE_BYE`, `RTP_OBSERVED_AFTER_BYE`,
`RTP_WITHIN_OBSERVED_SIGNALING_INTERVAL`, `TEMPORAL_ASSOCIATION_AMBIGUOUS` or
`TEMPORAL_ASSOCIATION_INSUFFICIENT_EVIDENCE`. A packet after BYE is not automatically
an error, and capture boundaries do not prove true RTP start or end.

RTCP compound components are associated to RTP source streams only through exact
capture-scoped UDP stream and SSRC references. SR sender and RR/SR report-block
association statuses are published as established, ambiguous, insufficient or
unsupported. Unbound components remain visible. Receiver-reported fraction lost,
cumulative packets lost and interarrival jitter are preserved with
`measurement_origin = RECEIVER_REPORTED`; jitter in RTP timestamp units is preserved,
and a millisecond conversion is published only with a proven unique RTP clock rate and
source association. Missing RTCP is never a QoS failure, and receiver-reported loss is
never local or network-confirmed loss. RTCP-to-call ownership is a separate gate: a
positive `LOGICAL_CALL_RTCP_ASSOCIATED` requires an accepted sender or reportee source
relationship, the uniquely owned logical-call transport, and no competing owner. When
every source association is ambiguous, the call-level RTCP status also stays ambiguous;
a nonempty association list is never sufficient.

The human report provides per-call signaling, SDP, RTP, RTCP and diagnostic sections
with the last supported evidence reference, first missing or abnormal boundary, reason
codes, excluded interpretations, additional evidence needed and per-branch ownership
scope. Detailed source artifacts remain available locally in the run directory.

### SIP final-response outcomes

SIP final responses are classified as observed procedure outcomes before any
boundary is selected:

- `SIP_POSITIVE_FINAL_OUTCOME_OBSERVED`: at least one accepted 2xx final response.
- `SIP_NEGATIVE_FINAL_OUTCOME_OBSERVED`: an explicit 3xx-6xx final response.
- `SIP_AUTHENTICATION_CHALLENGE_OBSERVED`: 401 or 407 without a proven accepted
  response in the same transaction.
- `SIP_CANCELLED_INVITE_OUTCOME_OBSERVED`: a proven ASSOCIATED CANCEL transaction with
  its own 200 response and the matching INVITE 487.
- `SIP_FORK_BRANCH_NEGATIVE_OUTCOME_OBSERVED`: a negative branch alongside an accepted
  branch of the same logical call.
- `SIP_PROCEDURE_CONTRADICTION_OBSERVED`: conflicting final responses for one proven
  transaction or branch.
- `SIP_PROTOCOL_VIOLATION_EVIDENCE`: a final response with explicit message-syntax
  evidence contradicting an applicable protocol rule.
- `SIP_FINAL_OUTCOME_NOT_OBSERVED`: no final response is present in the capture.
- `SIP_OUTCOME_IDENTITY_AMBIGUOUS`: final responses exist but identity is not accepted.

Response ownership is independent of the observed status code. For modern transactions
the top Via branch and sent-by must both match the request; a response whose top Via
sent-by was rewritten by an intermediate proxy remains `RESPONSE_ONLY`. The diagnostic
keeps that response visible with its event, frame, status, compatible-request count and
match reason (`VIA_SENT_BY_OR_TRANSPORT_MISMATCH`, `VIA_BRANCH_MISMATCH`,
`VIA_IDENTITY_MISSING`, `NO_COMPATIBLE_REQUEST` or `MULTIPLE_COMPATIBLE_REQUESTS`). It
does not promote the response to branch ownership, a protocol contradiction, or a call
verdict. A unique compatible request yields `SIP_UNBOUND_FINAL_RESPONSE_OBSERVED`;
multiple compatible requests yield `SIP_OUTCOME_IDENTITY_AMBIGUOUS`.

IMS Registration publishes both `registration_attempts` and
`registration_procedures`. An attempt is a transaction/hop evidence unit; a procedure
groups attempts that share capture-scoped Call-ID and From-tag evidence and a
compatible CSeq relationship. Multiple hop views do not become multiple independent
registrations. Authorized requests observed before a challenge are published as
authorization evidence, not retries. A challenge-to-retry association requires a later
authorized REGISTER with compatible identity and ordered CSeq after the challenge
response, and competing retries remain ambiguous. A registration 2xx is an observed SIP
response, not proof of persistent registration state.

A negative response is not a protocol violation. A matching CANCEL and 487 is normal
INVITE termination processing. A 401 or 407 is an authentication challenge, not an
authentication failure. Fork branches keep independent positive, negative and
cancelled outcomes; the logical call is `MIXED_FORK_OUTCOMES_OBSERVED` when accepted
and non-accepted branches coexist. An absent response is a missing observation, not a
locally inferred timeout; an observed 408 is retained as an explicit response.

The `diagnostic_result` also publishes `logical_call_outcome`, branch outcome records,
`first_observed_procedure_contradiction`, a bounded `invite_authentication_review`
(challenge, later authorized request, retry final response), hypotheses, and next
checks. `first_supported_protocol_deviation` is populated only by explicit protocol
violation evidence; negative, cancelled and mixed outcomes remain separate observed
fields.

### Per-call failure-boundary review

Each logical call publishes an ordered `diagnostic_review` covering SIP signaling
(initial INVITE, accepted provisional responses, final response, ACK, CANCEL, BYE and
release response, branch and fork identity), SDP signaling (accepted Offer/Answer,
repeated same-dialog observations, media sections and unbound observations), RTP
evidence (owned streams, sequence validation, wrap, reorder, duplicate and unobserved
slots, exact frames) and RTCP evidence (sender and reportee association, unbound
components, receiver-reported measurements).

The `diagnostic_result` keeps the boundary classes distinct:

- `OBSERVED_PROTOCOL_VIOLATION`: explicit message-syntax evidence contradicting an
  applicable protocol rule, with its exact event and frame reference.
- `OBSERVED_SIP_PROCEDURE_CONTRADICTION`: conflicting final responses for one proven
  transaction or branch.
- `OBSERVED_NEGATIVE_SIP_OUTCOME`: an explicit non-2xx final response that is not a
  proven cancellation.
- `OBSERVED_CANCELLED_SIP_OUTCOME`: a proven CANCEL-to-487 termination sequence.
- `OBSERVED_MIXED_SIP_OUTCOMES`: accepted and non-accepted fork branches coexist.
- `MISSING_OBSERVATION`: an expected observation is absent from the capture.
- `CAPTURE_VISIBILITY_LIMITATION`: evidence is present but cannot be extracted from the
  available capture view, such as encrypted or inaccessible signaling.
- `UNSUPPORTED_PROCEDURE`: the observed procedure is outside the accepted scope.
- `EXTRACTION_FAILURE`: an SDP body is present but its parsed observation is unavailable.
- `IDENTITY_AMBIGUITY`: logical-call identity is not independently accepted.
- `NO_ABNORMAL_EVIDENCE_OBSERVED`: the observed chain is complete within capture scope.

The last supported observation is always scoped to the logical call and its owned
evidence, never the capture's final frame. An RTP sequence gap is not network packet
loss, an RTCP receiver report is not a local measurement, and a missing SDP Answer in
a partially encrypted capture is not automatically an IMS network failure.

### Offline IMS evidence review pack

`--review-pack` turns the accepted IMS artifacts of one invocation into an
operator-facing review package. The pack is a navigation and explanation layer: it
re-publishes accepted producer conclusions, resolves each to a producer reference and,
where the reference carries one, a capture frame number, and never re-decodes SIP,
SDP, RTP or Diameter. It never changes a producer outcome.

```text
<output-dir>/
├── analysis.json          the normal unified report, plus a bounded review_pack block
├── report.txt             the normal text report, plus an IMS Evidence Review Pack section
└── ims-review/
    ├── index.md
    ├── manifest.json
    ├── evidence-index.json
    ├── signaling-timeline.md
    ├── registration-review.md
    ├── call-review.md
    ├── media-review.md
    ├── rx-review.md
    ├── gx-review.md        only when accepted Gx evidence exists
    ├── ims-epc-correlation-review.md   only when the cross-layer graph exists
    └── unresolved-evidence.md
```

The navigation chain is `diagnostic conclusion -> procedure/call -> transaction/branch
-> event reference -> capture frame`. Each evidence entry publishes the capture
SHA-256, source artifact type and SHA-256, the logical call / registration procedure /
transaction reference, the event reference, frame number, message occurrence, observed
protocol, bounded message or procedure type, evidence status, association status,
reason code and any missing or conflicting evidence. A well-formed reference that no
accepted artifact contains stays unresolved; the frame encoded in a reference is never
promoted to observed evidence, and a frame from a different capture is rejected as a
cross-capture reference.

Wireshark navigation helpers are frame-number-only display filters derived from accepted
references. They are capture-specific navigation aids, never analysis conclusions; each
filter is bounded and reports omitted frame counts, and per-frame message occurrence is
preserved separately in the timeline. Raw Call-ID, SIP URI, IP address, SSRC or
subscriber identity never appears in a filter.

Contract guarantees:

- Registration review distinguishes a candidate retry grouping from an established
  challenge-to-retry association. A procedure whose accepted association is rejected or
  ambiguous is never published as a confirmed retry, and a confirmed retry publishes
  the exact accepted challenge, retry and transaction references. Authorization presence
  is separate from successful authentication.
- Call review keeps observed SIP outcomes separate from transaction ownership. An
  unbound final response is published with its own status and reason code (for example
  `VIA_SENT_BY_OR_TRANSPORT_MISMATCH`), its compatible-request count and its frame, but
  never establishes branch ownership, an accepted INVITE rejection, busy state, service
  overload or a network-function root cause. A matching CANCEL transaction with its own
  200 response and the INVITE 487 is shown as normal termination processing, not a
  protocol violation.
- Media review publishes Offer/Answer exchanges, media sections, transport
  correlations, owned source streams with sequence-integrity counts, duplicate
  observation classifications, receiver-reported RTCP evidence and temporal status. It
  produces no MOS, confirmed packet loss, two-way-audio or call-success verdict.
- Rx review publishes the AAR/AAA, RAR/RAA, ASR/ASA and STR/STA inventory, media
  components, sub-components, flow descriptions, Codec-Data presence, Specific-Action
  values, authorization results, Rx-to-SDP and Rx-to-RTP flow association, and the
  bearer-evidence boundary. An Rx 2xxx is an observed authorization response, never
  `BEARER_ESTABLISHMENT_SUCCESS`, `RTP_DELIVERY_SUCCESS`, two-way audio or call success.
  A flow association requires exact capture-scoped endpoint equality and a unique SDP
  media candidate; a restrictive SDP direction without a proven owner remains a
  candidate and is never promoted.
- Conservation is explicit. Each collection publishes `produced`, `published` and
  `omitted` counts and a `conserved` flag; a truncated review never claims full
  coverage. Producer-declared totals, review-published counts and review-omitted counts
  remain separate. Unbound and ambiguous evidence stays visible in
  `unresolved-evidence.md` with a next check selected from an actual reason code.
- Provenance is validated. A source artifact whose capture identity differs from the
  capture is rejected as a cross-capture artifact; a declared artifact digest that does
  not match the file is rejected as a hash mismatch; an optional stage that did not run
  is reported as not observed rather than failed.
- The output is deterministic for the same capture and key context, bounded in size, and
  published atomically under `<output-dir>/ims-review/`. An existing pack is never
  replaced without `--force`.
- The review makes no network access; it consumes only local artifacts and local TShark
  dissection already recorded by the analysis.

An operator supplies a locally controlled IMS capture explicitly with `--capture`; the
workflow never scans a capture directory, never selects a capture by name and never
modifies IMS, EPC or 5GC configuration. A private-lab validation on a locally owned
capture is an optional operator action, not an automatic step, and a positive REGISTER
challenge/retry captured end-to-end remains a separate future acceptance target.

Acceptance gates for this capability are `IMS_REVIEW_PACK_GENERATED`,
`REAL_CAPTURE_REVIEW_VERIFIED`, `REGISTRATION_REVIEW_VERIFIED`, `CALL_REVIEW_VERIFIED`,
`MEDIA_REVIEW_VERIFIED`, `RX_REVIEW_PACK_GENERATED`, `RX_TO_SDP_FLOW_ASSOCIATION_VERIFIED`,
`RX_TO_RTP_FLOW_ASSOCIATION_VERIFIED`, `UNBOUND_RESPONSE_REVIEW_VERIFIED`,
`REGISTRATION_CANDIDATE_STATUS_INTEGRITY_VERIFIED`, `SOURCE_FRAME_NAVIGATION_VERIFIED`,
`CROSS_ARTIFACT_PROVENANCE_VERIFIED`, `COUNT_AND_OMISSION_CONSERVATION_VERIFIED`,
`EXISTING_DIAGNOSTIC_SEMANTICS_PRESERVED`, `OFFLINE_ANALYSIS_VERIFIED`,
`PRIVACY_VERIFIED`, `FULL_REGRESSION_VERIFIED` and `EXACT_SHA_CI_VERIFIED`. A positive
REGISTER challenge/retry captured end-to-end remains a separate future acceptance
target and is never satisfied by a synthetic test.

## 7. Diagnostic subjects

One capture may contain several independent diagnostic subjects: several UEs, several
PDU Sessions, or several lifecycle generations of the same numeric PDU Session ID.

The accepted `5gc-failure-boundary` Skill already establishes diagnostic groups and
their subject associations. The workflow does not re-derive them and does not create a
second correlation engine. It publishes every group the Skill established:

```text
diagnostic_group_reference     stable reference from the producing Skill
boundary_selection_status      that subject's own selection status
boundary_confidence            selection confidence, never causal confidence
first_abnormal_boundary        that subject's selected boundary, or null
candidate_boundary_count
source_domain_instances        source Domain plus a pseudonymous instance reference
subject_link                   the association basis the Skill used, and its context count
evidence_limitations
additional_evidence_needed
```

Rules the workflow preserves:

- Every subject keeps its own boundary status. A boundary selected for one subject is
  never presented as the result of another.
- A subject with no supported boundary stays explicitly `NO_ABNORMAL_BOUNDARY_OBSERVED`
  or `INSUFFICIENT_COMPARABLE_EVIDENCE`.
- Ambiguous associations stay ambiguous and never join another subject.
- The top-level `first_abnormal_boundary` field remains for compatibility. It is a
  limited summary view of the primary subject; `diagnostic_subjects` is the
  authoritative collection.

The workflow reads the accepted Orchestration output and projects it through an
explicit allowlist. Raw Orchestration JSON is never republished, and internal instance
identities become pseudonymous `inst-…` / `subj-…` references. At most 64 subjects are
published per domain; any omitted group is counted and reported as a limitation.

## 8. Reading the report

The text report has these sections, each of which states explicitly when it has no
supported data:

```text
Capture and Toolchain
Observed Protocols
Domain Detection and Execution
Protocol Extraction Coverage
Procedure Instances
Diagnostic Subjects
First Abnormal Boundary per Subject
Evidence Limitations
Additional Evidence Needed
Execution Failures
Interpretation Boundaries
```

For each selected boundary the report shows the exact frame number, protocol, message
identity, procedure family, procedure stage, deviation type, evidence level, selection
confidence, capture file, candidate reference, observation window and the accepted
evidence references, so every claim stays traceable to a frame.

### Boundary localization is not root-cause diagnosis

The workflow localizes the first abnormal evidence boundary per subject. It does not
establish a root cause, does not assign blame to a network function, does not rank
events by severity, and does not state that a procedure or a service succeeded. A
successful command exit means the workflow completed its supported processing.

`NO_ABNORMAL_BOUNDARY_OBSERVED` is a bounded statement about the analyzed scope. It is
not `NETWORK_HEALTHY`, `END_TO_END_SUCCESS` or `SERVICE_PASSED`.

### User-facing analysis versus benchmark scoring

The Golden Capture benchmark in `benchmarks/golden-captures/` compares automated
outputs against frozen independent human baselines and computes match rates. That
scoring is benchmark infrastructure. This workflow does not read or write benchmark
records, does not compute match rates, and does not move benchmark classification
policy into the product path. Running an analysis leaves the frozen benchmark tree
untouched.

## 9. Privacy and file-system safety

Public reports are built from explicit allowlists, not by dumping internal records:

- Capture identity is limited to base name, SHA-256, size, frame count and time range.
- Diagnostic subjects publish a stable reference, the source Domain, a pseudonymous
  instance reference and the association basis — never raw UE, session or subscriber
  identifiers.
- Subscriber identities, authentication material, raw NAS or GTP-U payloads and
  credential values are never published.
- Raw SIP bodies, raw SDP bodies, extracted plaintext bodies, endpoint keys and RTP
  payloads are never published or tracked. The media adapter retains bodies only in
  memory. GTP inner endpoints, when used, are published only as capture-scoped HMAC
  references.
- Free-text statements coming from the accepted components are scrubbed of absolute
  paths and long identifier-like digit runs. Structured evidence fields such as frame
  numbers and protocol identities are preserved exactly.

File-system rules:

- The input capture is opened read-only and never modified.
- The work directory must be outside the repository.
- The output directory must not be inside `benchmarks/golden-captures/`.
- Work and output directories must not be equal or contain one another, so final
  reports never sit among raw intermediate artifacts.
- Paths are resolved before comparison, so a symlink cannot reach a protected tree.
- Existing reports are never replaced without `--force`, and `--force` replaces only
  the report pair.
- Both reports are staged before publication. Publication is sequential with rollback:
  if the text report cannot be published, the previous JSON report is restored. This
  is a deterministic recovery contract, not transactional atomicity against process
  death — after an interrupted publication, re-run the command.
- A failed run never leaves a stale successful report unmarked: when an earlier
  `analysis.json` exists it is preserved and the failure is recorded in
  `analysis.failure.json`.

## 10. EPC protocol extraction versus EPC procedure diagnosis

Three capabilities must not be conflated:

| Capability | Status |
| --- | --- |
| EPC protocol extraction (S1AP, EPS NAS, GTPv2-C) | Implemented as standalone Protocol Skills |
| EPC procedure diagnosis | Implemented for bounded EPS Attach and bounded GTPv2-C session-control evidence |
| Unified EPC execution through this workflow | Implemented for both bounded paths, separately or together |

The two EPC Protocol Skills remain independently executable:

```bash
python3 skills/protocol/s1ap/scripts/extract-s1ap.py capture.pcap --output s1ap-events.jsonl
python3 skills/protocol/s1ap/scripts/s1ap_timeline.py s1ap-events.jsonl --format text

python3 skills/protocol/nas-eps/scripts/extract-nas-eps.py capture.pcap --output nas-eps-events.jsonl
python3 skills/protocol/nas-eps/scripts/nas_eps_timeline.py nas-eps-events.jsonl --format text
```

`--domains epc` runs the bounded chain — S1AP extraction, NAS-EPS extraction,
GTPv2-C extraction, GTPv2-C transaction correlation, GTP-U extraction, GTP-U stream
summarisation, EPS Attach analysis, EPC session-control analysis, EPS default-bearer
analysis, S1-U GTP-U observation, bearer lifecycle, session identity, release
narrative, evidence audit, idle-mode and service-recovery analysis, and the EPC
failure-boundary orchestration — and `--domains auto` selects it when EPC access
signaling is confirmed. S1AP and NAS-EPS extraction receive a capture-scoped key
and the capture SHA-256 so temporary identities are published only as keyed
references. A capture that carries only GTPv2-C still produces a usable EPC result;
a capture that carries only S1AP/NAS-EPS keeps the accepted Attach result; a
capture without GTP-U reports `NOT_OBSERVED_IN_CAPTURE` for the user plane and
infers no delivery.

EPC coverage is bounded. Paging, DDN, Service Request, TAU, Detach and access
release procedure evidence are implemented. S1/X2 handover, Path Switch, Reset,
Error Indication procedure evidence and EPC CUPS are not implemented. A missing
procedure observation is not a network failure. EPS bearer identity follows the
corrected four-bit domain: 0 unassigned, 1-4 extended and capability-dependent,
5-15 conventional, above 15 invalid. The EPC session-identity and lifecycle
producers publish 1-4 as `ITEM_IDENTITY_EXTENDED_UNQUALIFIED`; without UE/MME
capability evidence they establish no bearer association, closure candidate or
generation.

The idle-mode analysis projects temporary identities with a capture-scoped key.
A positive Paging association requires one episode and one supported classic
response in the same allocation epoch with matching projected identity, capture
digest and GUMMEI on both frames. A short identity alone is insufficient.

For a deterministic offline check of this evidence path, run
`python3 scripts/epc-golden-regression.py` from a local checkout or clean export.
The case uses synthetic normalized artifacts, not a PCAP. Evidence Review
preserves the Paging relationship's exact status and frames, and classifies
unestablished associations as unresolved. Failure Boundary analyzes independent
procedure records, not relationship rows, so a Paging candidate does not create
a selectable abnormality. A separate observed Service Reject exercises actual
boundary selection. These checks do not certify unified raw-PCAP replay,
network-namespace isolation, or offline model execution.

Independent evidence includes service and access recovery from an accepted
Initial Context Setup pair, logical bearer continuity, recovered tunnel generation
and post-recovery GTP-U observation. Recovery never proves delivery and DDN
context never proves DDN causation.

The EPC result reports procedure instances, per-stage observations, procedure-local
deviations with exact frames, and diagnostic subjects whose `subject_type` is
`EPS_ATTACH`, `EPC_SESSION_CONTROL`, `EPS_DEFAULT_BEARER`, `EPC_IDLE_MOBILITY` or
`EPC_S1U_OBSERVATION`.
A fifth EPC step publishes bounded bearer lifecycle-generation evidence beneath the
EPC domain result: repeated S1-U F-TEID advertisements are consolidated into an
advertisement family only when one accepted transaction proves the request/response
relationship, a generation closes only when an accepted release names the endpoint it
releases or is bound to its session context through the reviewed session-context
path, and observed G-PDUs are attributed to a proved generation from frame-level
events with conserved packet and octet accounting. Unresolved packets stay visible,
no generation subject is invented, and a lifecycle failure degrades the EPC status
instead of being reported as completed.
A sixth EPC step, the session-identity bridge, runs before the lifecycle step and
evaluates hop-local session contexts, cross-interface endpoint correspondence and
session identity, release-to-session bindings and reviewed generation-closure
candidates; the lifecycle step consumes it through a documented input contract, and
the failure-boundary orchestration runs afterwards with unchanged inputs so boundary
selection stays independent of identity evidence.
An S1-U observation subject reports one directed GTP-U stream with its observed G-PDU
and payload-octet counts and its `SUPPORTED`/`AMBIGUOUS`/`NOT_ESTABLISHED`
association; it never claims UE delivery or application reachability. A default-bearer subject
reports its ESM stages (`OBSERVED`, `NOT_OBSERVED`, `UNAVAILABLE_PROTECTED`,
`AMBIGUOUS`, `INSUFFICIENT_EVIDENCE`), the item-scoped S1-U E-RAB endpoints, and its
`attach_association` and `cross_interface_association` status; a tunnel link is
`SUPPORTED` only on exact S1-U transport-layer-address and GTP-TEID equality and is
never `ESTABLISHED`, because an E-RAB identity is never equated with an EPS bearer
identity. Published S1-U endpoint evidence keeps its provenance: an S1AP E-RAB item
reports the receiving role the S1AP message fixed and no GTPv2-C interface type,
while an interface type is reported only when a GTPv2-C F-TEID actually advertised
one. The `epc-failure-boundary` Orchestration Skill
then selects, per subject, the earliest supported abnormal observation with its
exact frame and protocol evidence; the domain-level `boundary_selection_status`
becomes `EVALUATED_PER_SUBJECT`, the domain-level `first_abnormal_boundary` stays
null and no single global EPC boundary is asserted. Session-control subjects report the protocol
outcome separately from the correlation status, keep message and bearer Cause apart,
carry item-scoped bearer evidence, and state `cross_interface_association` and
`attach_association` as `NOT_ESTABLISHED`. The result never reports a bearer, PDN or
service verdict, and it never selects a global first-abnormal boundary: EPC boundary
selection is reported as `NOT_EVALUATED` until an EPC Analysis Orchestration Skill
exists. Complete ESM semantics, dedicated-bearer lifecycle, PDN-disconnect
lifecycle, cross-interface session association and user-plane verification remain
outside the implemented scope.

When the accepted GTPv2-C transaction artifact contains Create, Update or Delete
Bearer transactions, the unified EPC path invokes the accepted dedicated-bearer
control-plane producer and keeps its bounded summary under
`dedicated_bearer_control`. The summary separates message outcomes from
bearer-item outcomes, preserves established, ambiguous and not-established item
associations, exposes completeness and omission counts, and states that observed
control outcomes do not prove end-to-end dedicated-bearer activation. A capture
without any such transaction publishes `NOT_OBSERVED_IN_CAPTURE`; a producer
failure keeps the existing EPC evidence and makes the domain `PARTIAL` (or
`FAILED` when no usable procedure evidence remains) rather than `COMPLETED`.
The Evidence Review Pack consumes the same artifact as an optional bounded source
and remains valid when an older pack omits it. Both consumers validate the complete
accepted Domain artifact contract before publication: identity, compatible analysis
version, required collections and provenance, strict integer counts, omission
metadata, boundedness limits, and declared/published/omitted consistency. A supplied
optional Review source that violates this contract is rejected as
`SUPPLIED_ARTIFACT_INVALID`; an absent optional source remains
`OPTIONAL_ARTIFACT_NOT_SUPPLIED`. Producer-declared totals are preserved separately
from producer-published and Review-display counts, source omission is kept separate
from display omission, and any breakdown computed only from the visible subset is
labelled `VISIBLE_SUBSET_ONLY`.

When the accepted control artifact exists, the unified EPC path also publishes
`epc-dedicated-bearer-timeline-analysis.json`. The timeline is anchored on the
control transaction request/response frames and lists observed dedicated ESM
(197/198/199, 201/202/203, 205/206) and standalone S1AP E-RAB Setup/Modify/Release
item references. It resolves a cross-layer association only with capture-scoped
UE-context evidence shared between the control observation and the access
observation; EBI-only, E-RAB-ID-only and temporal-proximity shortcuts remain
candidates or ambiguity. An S1AP relationship additionally requires a matching
valid E-RAB item identity and a complete request/completion pair in the correct
procedure scope. The overall three-plane status is `ESTABLISHED_BY_EVIDENCE` only
when both NAS-ESM and S1AP layers are independently established; one proven layer
is summarized as NAS-only or S1AP-only partial proof. Missing or unsupported access
evidence is published as `NOT_OBSERVED` or `UNSUPPORTED_EVIDENCE`, never as a
fabricated stage. Upstream control completeness is preserved, supplied-empty inputs
are distinct from unsupplied inputs, exhaustive coverage is never assumed, and
mixed-capture control artifacts are rejected. The Review Pack consumes the timeline
as a second optional bounded source and validates its Schema and count identity
before publication.

A separate optional attribution artifact exposes control-to-access feasibility using
only accepted evidence. Control-to-session attribution applies the accepted
receiver-scoped control-plane F-TEID and path-peer rule against established
hop-local contexts. NAS-to-S1AP ownership requires the observed enclosing S1AP
message, a declared embedded NAS-PDU, matching capture/frame identity and exactly
one owning UE context. S1AP E-RAB bearer endpoint equality is published as
`ENDPOINT_CORRESPONDENCE_ONLY`; it is never promoted to UE identity. Every entry
states its established links, limiting evidence and the additional identity bridge
needed. The artifact is optional and validated by the Unified EPC and Review Pack
consumers.

The Review Pack navigation index registers the bounded `narrative_subjects`,
derived `narrative_groups` and nested `narrative_bearer_endpoints` collections
alongside the already-published session contexts, streams, generations,
observations and Dedicated Bearer collections. An Audit Subject reference resolves
only when the owning source artifact is present, the capture identity matches, the
exact reference is an explicit identity of one source object and no ambiguity
applies. Relationship-only mentions, genuinely absent objects, source-omitted
objects, missing optional artifacts, cross-capture collisions, accounting labels
and insufficient metadata remain explicitly classified and are never silently
converted into resolved targets. `navigation_summary` reports resolved and
unresolved reference counts, classification counts and separate source-omission
and display-omission counts; unresolved references may remain in a correct pack.

### EPS Attach and S6a/S6d joint evidence

When a capture carries readable Diameter evidence, the unified EPC path runs the
Diameter Core extraction, Diameter Core transaction correlation, Diameter EPC
application analysis and the bounded EPS Attach/S6a joint producer. Each component
is interpreted by its accepted exit-code contract: exit 0 is success, exit 3 is the
only legitimate empty result, and exit 2, 4, 5, 6 or any unexpected code is a
component failure. A reported success without its required output artifact, an
unreadable artifact and a stale artifact are failures as well. The machine-readable
failure code identifies the responsible stage: `DIAMETER_CORE_EXTRACTION_FAILED`,
`DIAMETER_CORE_CORRELATION_FAILED`, `DIAMETER_EPC_ANALYSIS_FAILED` or
`ATTACH_S6A_JOINT_ANALYSIS_FAILED`. An observed Diameter failure keeps independently
valid Attach evidence and makes the EPC domain `PARTIAL`; `FAILED` is used only when
no trustworthy EPC result remains.

The joint producer records capture and artifact SHA-256 values, but a digest
identifies a supplied file and does not by itself prove that an analysis artifact
was generated from a capture. A standalone `--capture` without coordinated-run
evidence is published as `CAPTURE_HASH_OBSERVED_UNBOUND`; equal filenames remain
`FILENAME_MATCH_ONLY`. The unified path writes a coordinated-run manifest recording
the run identifier, capture digest, both artifact digests, producer identities and
the producer invocations executed during that run. The joint model verifies those
digests before publishing `VERIFIED_COORDINATED_CAPTURE_CONTEXT`. A capture or
artifact digest contradiction is rejected as invalid input, and a manifest supplied
without a verifiable capture remains `DECLARED_PROVENANCE_UNVERIFIED`. Verified
common-capture provenance affects frame ordering only and never creates a per-UE
Attach/S6a identity link.

Each projected collection publishes an explicit conservation model:
`source_total = published + omitted_by_producer + omitted_by_projection`. The
`timeline`, `attach_inventory` and `diameter_inventory` blocks retain the source
order of published records, and a truncated subset is never labelled complete. The
JSON report and the text report use the same counts.

## 11. EPC and IMS implementation boundary

IMS appears in the capability contract with `implementation_status: IMPLEMENTED` and
executes the accepted SIP extractor, optional Diameter Core extractor and correlator,
Diameter IMS Cx/Dx analyzer, IMS Registration analyzer and IMS Session analyzer. The
unified workflow owns execution, provenance, status and report composition only; it
does not decode SIP or Diameter, rematch transactions or reconstruct dialogs.

IMS protocol extraction is bounded to plaintext SIP and plaintext Diameter. A capture
with SIP observed but no plaintext SIP is `NO_PLAINTEXT_EVENTS`, not a fabricated
failure. Diameter present without reviewed Cx/Dx messages is `NO_CXD_OBSERVATIONS`.
SIP registration, Diameter Cx/Dx and SIP session inventories remain independent; no
subscriber identity bridge is introduced and cross-protocol association remains
`NOT_ESTABLISHED`.

Diameter Rx media-authorization evidence is implemented through `diameter-ims-rx`, and
Diameter Gx policy-control and PCC Rule evidence is implemented through `diameter-gx`;
both remain separate from bearer establishment, rule enforcement and media delivery.
Diameter charging, IMS
session modification, IMS subscriber-identity bridging and end-to-end IMS root-cause
fault isolation remain planned and are not advertised as implemented. SDP/RTP media composition and per-call logical diagnostics
are implemented only in the offline `--with-media` path. EPC remains the
bounded path described in section 10.

Adding a domain means adding its real Protocol and Domain Skills, then registering a
domain adapter that produces the same `domain_results` shape. The report envelope,
execution statuses, exit codes, privacy rules, subject reporting and output layout
already support multiple independent domains. EPC and IMS were added this way without
changing the 5GC procedure path. IMS failure in one component preserves independently
valid SIP, Diameter or other IMS component results, and the report distinguishes
`NOT_OBSERVED`, `NOT_SUPPLIED`, `UNSUPPORTED`, `INCOMPLETE`, `AMBIGUOUS`, extraction
failure and Domain failure instead of collapsing them into one `FAILED` label.
