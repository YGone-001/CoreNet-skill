# Diameter IMS Rx

Bounded Diameter Rx application evidence over accepted `diameter-core` events
and transactions.

## What it answers

- Which Rx AAR/AAA, RAR/RAA, ASR/ASA and STR/STA messages were observed.
- Which AAR/AAA Request/Answer pairs Diameter Core established (matched, open,
  response-only or ambiguous).
- What base and reviewed 3GPP Experimental-Result the capture reported.
- How many media components, sub-components and flow descriptions were present,
  whether Codec-Data and Specific-Action were observed.
- Flow direction and (with a local key) capture-scoped endpoint references for
  association with SDP/RTP evidence.

## What it does not answer

An Rx 2xxx is an observed Diameter success response. It is **not** proof that the
PCRF installed a policy, that a dedicated bearer was established, that RTP was
delivered or that audio works. The analysis publishes
`BEARER_ESTABLISHMENT_NOT_PROVEN` and `RTP_DELIVERY_NOT_PROVEN` on every
observation, and never joins a Diameter Session-Id to a SIP Call-ID.

## Usage

```bash
python3 skills/protocol/diameter-ims-rx/scripts/analyze-diameter-ims-rx.py \
  --events diameter-events.jsonl \
  --transactions diameter-transactions.json \
  --output diameter-ims-rx-analysis.json \
  --timeline-output diameter-ims-rx-timeline.txt \
  --capture-sha256 <64-lowercase-hex> \
  --endpoint-key-file /private/endpoint.key
```

Exit codes: `0` success, `2` invalid input, `3` no Rx observations (not an IMS
failure), `6` output failure.

## Application identity and commands

| Application-ID | Command | Request/Answer | Procedure |
| --- | --- | --- | --- |
| 16777236 | 265 | AAR/AAA | AA |
| 16777236 | 258 | RAR/RAA | Re-Auth |
| 16777236 | 274 | ASR/ASA | Abort-Session |
| 16777236 | 275 | STR/STA | Session-Termination |

Application-ID matching is mandatory; command code alone is insufficient.

## Privacy

Session-Id, Subscription-Id, origin/destination identities, Flow-Description
endpoint values and Codec-Data are never published. Flow endpoints are reduced to
capture-scoped HMAC references. See `references/privacy.md`.

## References

`references/standards.md`, `commands.md`, `avp-reference.md`, `evidence-model.md`,
`privacy.md`, `failure-cases.md`.