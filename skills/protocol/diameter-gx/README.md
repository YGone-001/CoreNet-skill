# Diameter Gx

Bounded Diameter Gx policy-control and PCC Rule evidence over accepted
`diameter-core` events and transactions.

## What it answers

- Which Gx CCR/CCA and RAR/RAA messages the capture shows.
- Which capture-local IP-CAN session an observation belongs to and which
  initial, update, termination, event or re-auth request was observed.
- Which PCC rule installation and removal instructions were observed, with
  dynamic definitions and predefined rule-name / rule-base-name references.
- Which rule-level status and failure reports were observed, including reports
  that have no matching observed installation instruction.
- Which reviewed QoS (QCI, ARP, GBR, MBR, APN-AMBR) and Flow-Information values
  were present, with bounded Flow-Description parsing.
- Which base and 3GPP Experimental-Result the capture reported.

## What it does not answer

A Gx rule instruction is not proof that a PCC rule was enforced. A 2xxx
response is not proof that a dedicated bearer was established, that E-RAB or NAS
bearer activation happened, that user-plane traffic was delivered or that audio
works. The analysis publishes `RULE_ENFORCEMENT_NOT_PROVEN`,
`BEARER_ESTABLISHMENT_NOT_PROVEN` and `MEDIA_DELIVERY_NOT_PROVEN`, and it never
joins a Diameter Session-Id to a SIP Call-ID or a Gx rule to a GTPv2-C bearer.

## Usage

```bash
python3 skills/protocol/diameter-gx/scripts/analyze-diameter-gx.py \
  --events diameter-events.jsonl \
  --transactions diameter-transactions.json \
  --output diameter-gx-analysis.json \
  --timeline-output diameter-gx-timeline.txt \
  --capture-sha256 <64-lowercase-hex> \
  --endpoint-key-file /private/identity.key
```

Exit codes: `0` success, `2` invalid input, `3` no Gx observations (not an EPC
or IMS failure), `6` output failure.

## Application identity and commands

| Application-ID | Command | Request/Answer | Procedure |
| --- | --- | --- | --- |
| 16777238 | 272 | CCR/CCA | Credit-Control |
| 16777238 | 258 | RAR/RAA | Re-Auth |

Application-ID matching is mandatory; command code alone is insufficient. A Gy
CCR (Application-ID 4) is ignored, and an unknown Gx command keeps its numeric
identity without lifecycle semantics.

## Privacy

Session-Id, Subscription-Id, origin/destination identities, raw rule names and
Flow-Description values are never published. Rule names and flow endpoints are
reduced to capture-scoped HMAC references. See `references/privacy.md`.

## References

`references/standards.md`, `commands.md`, `avp-reference.md`,
`ip-can-session-evidence.md`, `pcc-rule-evidence.md`, `qos-flow-evidence.md`,
`evidence-model.md`, `privacy.md`, `failure-cases.md`.
