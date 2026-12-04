# Offline Agent Operation

This document defines how an AI Agent without Internet access selects, executes
and interprets CoreNet Skill capabilities. It is permanent product governance,
not an optional convenience layer.

## Offline-first product constraint

CoreNet Skill is an offline-first core network expertise and analysis Skill
system intended for AI Agents without Internet access. Supported runtime tasks
must rely on local knowledge, local dependencies, local artifacts and
user-authorized local evidence. An Agent must never initiate an unauthorized
online lookup to understand a supported operation.

The repository provides Skill knowledge and tooling for an Agent whose inference
environment has already been provisioned. It does not include a language model
and does not implement a local model server.

When local knowledge or evidence is insufficient, the Agent must identify the
missing information explicitly and preserve uncertainty. It must not invent
protocol behavior, a packet observation or a causal conclusion.

## Operating modes

| Mode | Input | What the Agent does | What it must not do |
| --- | --- | --- | --- |
| Knowledge-only | A question, a log excerpt or a design review | Explain standard behavior, name the proof dimensions a supported task requires, list the next local evidence to collect | Present a hypothetical cause as a confirmed finding |
| Evidence-assisted | User-supplied logs, structured events or partial signaling | Separate observed facts, supported relationships, possible explanations and missing evidence | Require a PCAP when the supplied evidence is sufficient |
| Local PCAP | A capture plus a local work and output directory | Run the local tools, consume accepted artifacts, publish bounded evidence | State delivery, audio, enforcement or call success without proof |

A missing prerequisite never silently degrades a conclusion. When TShark, a
schema, an upstream artifact or key material is unavailable, the Agent reports
the missing prerequisite and keeps knowledge-only capability.

## Task routing

The machine-readable routing contract is [offline-routing.json](offline-routing.json).
It maps a user task to the primary Skills, the local references to read, the
entrypoints to execute and the local answers that do not need a capture.

| User task | Primary local capability |
| --- | --- |
| Explain Rx AAR/AAA | `diameter-ims-rx` |
| Explain PCC rule installation | `diameter-gx` |
| Diagnose a Create Bearer rejection | `gtpv2`, `epc-procedures` |
| Explain Linked EBI | `epc-procedures` identity references and [IMS-EPC evidence knowledge](IMS-EPC-EVIDENCE-KNOWLEDGE.md) |
| Investigate VoLTE no-audio | `ims-media-session`, `diameter-ims-rx`, `diameter-gx`, `epc-procedures`, cross-layer producer |
| Investigate 5GC registration | `5gc-registration-mobility`, `ngap`, `nas-5gs` |
| Interpret GTP-U tunnel ownership | `gtpu`, `epc-procedures` bearer lifecycle |
| Review a SIP rejection | `sip`, `ims-session` |
| Troubleshoot VoLTE registration or call failure | `volte-troubleshooting`, `ims-registration`, `sip` |
| Troubleshoot both-way or one-way no-audio | `volte-troubleshooting`, `ims-media-session`, `gtpu` |
| Build a troubleshooting review from a local capture | `volte-troubleshooting` context builder plus `corenet-analyze.py --troubleshooting-pack` |

Routing is purely local. A URL in a reference file is a citation for human
verification, never a runtime dependency.

## Local knowledge policy

Local knowledge supplied for a supported operation must be sufficient for an
offline Agent to:

1. select the Skill;
2. state what it can and cannot do;
3. read the required local references;
4. identify the required input artifacts;
5. know how those artifacts are produced;
6. run the documented local command;
7. interpret the output;
8. know which proof dimensions are mandatory;
9. know which conclusions remain unsupported;
10. choose an appropriate local next check;
11. fail explicitly when a tool or artifact is missing; and
12. stop when the evidence is insufficient.

A statement that a capability exists is not knowledge. The Skill reference must
explain the identifiers, the normative direction mapping, the mandatory proof
dimensions and at least one counterexample. [IMS-EPC evidence knowledge](IMS-EPC-EVIDENCE-KNOWLEDGE.md)
covers the cross-layer workflow. Each Protocol and Domain Skill carries its own
`SKILL.md` and `references/` material.

## Runtime dependency contract

| Dependency | Requirement | Behavior when missing |
| --- | --- | --- |
| Python | 3.10 or later, standard library only | Every executable entrypoint fails locally with a clear interpreter error |
| TShark | Locally installed decoder for capture input; 4.2.2 or newer for the Diameter and SIP families, 4.7.1 for NGAP/NAS/S1AP/GTPv2 review | `EXIT_TOOL_UNAVAILABLE` for capture input; JSONL, PDML and structured-event input stays executable |
| Wireshark dissector tables | Installed with TShark | Field discovery reports the missing decoder instead of guessing a field |
| Local key material | A 32-byte owner-only key plus the capture SHA-256 for keyed identity projections | Keyed references report `UNAVAILABLE`; an unkeyed or reversible identity is never substituted in published output |
| Upstream Skill artifacts | Accepted JSON artifacts from the lower-layer producers | The consumer reports `NOT_OBSERVED` or `INSUFFICIENT_EVIDENCE`; it does not re-decode packets |
| Disk | A work directory outside the repository and an output directory that is neither the work directory nor its parent | The workflow rejects the path before analysis |

Runtime must not invoke `pip install`, execute `git clone`, retrieve remote
schemas, download model weights or standards, request external credentials,
contact external APIs, enable telemetry or fall back to a remote service.

TShark is the only external executable dependency. It is a local dissector, not
a remote analysis service.

## Missing prerequisite behavior

- A missing capture is `CAPTURE_NOT_FOUND`; it is not an empty result.
- A missing or unreadable TShark is `EXIT_TOOL_UNAVAILABLE`; it is not "no
  protocol observed".
- A malformed input source is `INVALID_SOURCE`; it is not `NOT_OBSERVED`.
- A missing key yields `UNAVAILABLE`, never an unkeyed digest presented as a
  stable published identity.
- A missing upstream artifact yields `NOT_OBSERVED` for that stage while other
  valid stages keep their independent conclusions.
- An absent optional stage is not a failed stage.

## Offline execution acceptance

Actual network-isolated execution uses a Linux network namespace with no
external connectivity:

```sh
unshare -n python3 scripts/validate-offline-readiness.py --execute
```

The validator first checks local references, manifests, routing and dependency
declarations, then executes bounded local entrypoints inside the isolated
namespace. A platform without a verified isolation mechanism reports the
isolation check as not run instead of claiming offline verification.

Knowledge-only sufficiency is exercised against the representative tasks in
[offline routing](offline-routing.json) and the explanations in
[IMS-EPC evidence knowledge](IMS-EPC-EVIDENCE-KNOWLEDGE.md#required-offline-explanations).
A focused task never requires loading every IMS or EPC reference. Actual
model-driven Agent execution is reported separately and is `NOT_VERIFIED` when no
offline-capable Agent environment is available.

Clean-export qualification does not require Git metadata. The exported tree runs
the EPC validators and the endpoint-key guard, and a network-isolated
`corenet-analyze.py --offline` real-capture run succeeds without `.git`. Git is a
maintenance tool, not an offline runtime dependency.

## Offline capability matrix

| Capability | Local knowledge | Local tools | Offline verified | Limitations |
| --- | --- | --- | --- | --- |
| Discover a Skill for a task | `offline-routing.json`, Skill `SKILL.md` | none | structure and reference checks | Natural-language matching depends on the Agent |
| Explain Rx AAR/AAA and result dimensions | `diameter-ims-rx/references` | none | reference checks | No PCRF-internal behavior |
| Explain PCC rule installation | `diameter-gx/references` | none | reference checks | No rule-enforcement proof |
| Explain the EBI value domain | `volte-troubleshooting/references`, `epc-procedures/references` | none | reference checks | 1-4 qualification needs UE/MME capability evidence |
| Diagnose a Create Bearer rejection | `gtpv2`, `epc-procedures` references | capture decoder when a PCAP is supplied | isolated structured-event execution | No user-plane delivery proof |
| Associate a tunnel generation with RTP | cross-layer knowledge, `gtpu` references | GTP-U summary, cross-layer producer | isolated structured-event execution | Requires decoder-proven inner flow |
| Review standalone registration evidence | `volte-troubleshooting/references/registration-failures.md` | Python context builder | deterministic builder tests | Cross-layer relationships stay unproven |
| VoLTE troubleshooting knowledge | `skills/domain/volte-troubleshooting/references` | none | reference and routing checks | No real positive end-to-end chain |
| VoLTE troubleshooting from accepted artifacts | `volte-troubleshooting` context schema | Python | deterministic builder and schema tests | No model-driven Agent execution |
| Evaluate a structured troubleshooting answer | `tests/agent-evaluation` | Python evaluator | Level B deterministic checks | Level C and Level D are not claimed |
| Diagnose an EPC Attach or bearer outcome | `epc-procedures` references | Python EPC Domain producers | structured-artifact execution | Paging, Service Request, TAU and mobility evidence are not implemented |
| Review EPC S6a/S6d results | `diameter-epc` references | Python Diameter EPC producer | structured-artifact execution | Interface identity is unproved; vectors are redacted |
| Inspect EPC tunnel generations | `epc-procedures` lifecycle references | Python lifecycle producer | structured-artifact execution | A generation closes only through an accepted release naming the endpoint |
| Troubleshoot EPC idle mode from knowledge | `s1ap`/`nas-eps` references | none | reference checks | No Paging/Service Request/TAU evidence producer |
| Evaluate a structured EPC answer | `tests/agent-evaluation/scenarios/epc-scenarios.json` | Python evaluator | Level B pilot checks | Level C and Level D are not claimed |
| Full unified PCAP workflow | `ANALYSIS-WORKFLOW.md` and Skill references | TShark plus Python | isolated where a local decoder and capture exist | Real-capture acceptance is reported separately |
| Real-capture operational acceptance | local corpus provenance | TShark plus Python | recorded per capture, never inferred from CI | Captures are never uploaded |

Offline readiness is not end-to-end VoLTE operational acceptance. The two are
reported independently.

## Privacy boundary

Raw captures, extracted SIP/SDP bodies, subscriber identities, RTP payloads,
endpoint keys and cross-layer run directories remain local. Published artifacts
carry capture-scoped keyed references only. On POSIX, work directories are 0700
and retained intermediates are 0600. Windows and SMB shares cannot enforce those
POSIX modes; access control there depends on the host ACL and share
configuration, and the workflow states that limitation instead of claiming an
enforcement it cannot provide.
