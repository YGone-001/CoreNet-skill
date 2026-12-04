# VoLTE Troubleshooting

Offline, scenario-oriented VoLTE troubleshooting over accepted IMS, EPC,
Diameter and GTP-U evidence.

## Purpose

The Skill turns a reported symptom or an accepted analysis artifact into a
bounded troubleshooting assessment: what is observed, what is established, what
is missing, which hypotheses remain, which local checks discriminate between
them, and which conclusions are unsupported.

## Installation and dependencies

- Python 3.10 or later, standard library only.
- TShark only when a capture must be analyzed by the unified workflow; the
  knowledge-only and evidence-assisted modes need no decoder.
- Local references in `references/` are sufficient for the supported scenarios.
- No online standards retrieval, remote inference, package installation or
  telemetry is required.

## Inputs

- `analysis.json` produced by `scripts/corenet-analyze.py`.
- The retained `ims-epc-correlation-analysis.json` when present (schema 2.0.0,
  2.1.0 or 2.2.0).
- Available standalone IMS/EPC evidence inside `analysis.json`, such as SIP,
  registration, Cx/Dx, session, SDP, Rx, Gx, bearer and media evidence.
- Optional review artifacts and user-supplied logs or messages.

## Outputs

- `volte-troubleshooting-context.json` — bounded, schema-validated context.
- `volte-troubleshooting-review.md` — operator-readable assessment.

## Usage

```bash
python3 skills/domain/volte-troubleshooting/scripts/build-troubleshooting-context.py \
  --analysis /data/output/analysis.json \
  --output-dir /data/troubleshooting
```

The builder is deterministic and works after the default cleanup of sensitive
intermediates. It never reads the capture. A missing cross-layer artifact is
reported as an evidence-availability limitation and does not block analysis of
available standalone evidence.

## Supported scenarios

IMS registration, SIP call setup and termination, SDP negotiation, Rx media
authorization, Gx/PCC policy, dedicated bearer and E-RAB/NAS activation, GTP-U
transport, both-way no-audio, one-way audio, and IPv4/IPv6 media interworking.

## Limitations

- No MOS, audio-quality, media-delivery or call-success conclusion.
- No PCRF/PCEF/IMS/UE internal-decision inference.
- No root cause without a semantically valid claim witness.
- No production changes or state-changing remediation.
- Actual model-driven Agent evaluation is not performed by this package; the
  deterministic Level B evaluation package is in `tests/agent-evaluation/` and
  separates semantic review from structural checks.

## Provenance

Original CoreNet Domain-layer composition. No upstream code is imported.
Specification citations are provenance for human verification and are not
runtime dependencies.
