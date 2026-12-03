# QoS and flow evidence

## QoS-Information (1016)

Published per message scope or per rule-definition scope:

- QoS-Class-Identifier (1028) with reviewed QCI name.
- Allocation-Retention-Priority (1034): Priority-Level (1046),
  Pre-emption-Capability (1047), Pre-emption-Vulnerability (1048).
- Guaranteed-Bitrate-UL (1026), Guaranteed-Bitrate-DL (1025).
- Max-Requested-Bandwidth-UL (516), Max-Requested-Bandwidth-DL (515).
- APN-Aggregate-Max-Bitrate-UL (1041), APN-Aggregate-Max-Bitrate-DL (1040).

Bandwidth values keep their raw numeric meaning with `bandwidth_unit =
bits_per_second`. No unit conversion or measured-throughput interpretation is
performed. Missing structure or attributes are published in `missing_evidence`.

Scopes stay distinct: requested QoS (CCR from the PCEF), policy-provided QoS
(CCA/RAR), rule-definition QoS, and actual bearer QoS (outside this producer).

## Flow-Information (1058)

Each flow publishes:

- Flow-Direction (1080): UNSPECIFIED, DOWNLINK, UPLINK or BIDIRECTIONAL.
- the IPFilterRule direction token (`in` / `out`) separately, never conflated
  with Flow-Direction;
- bounded action and protocol parsing;
- `flow_description_status`: `DECODED`, `UNDECODED` or `MALFORMED`;
- capture-scoped HMAC endpoint references for a decoded UDP endpoint only.

Only `permit`/`deny`, `in`/`out`, and `from ... to ...` forms are parsed. An
unprovable form is `MALFORMED` and no direction, endpoint or wildcard semantics
are invented. `any` / `assigned` endpoints remain unavailable rather than being
resolved.

Flow endpoint references use the repository `sdp-rtp` capture-scoped HMAC
construction, so they are comparable with SDP/RTP evidence without revealing
the endpoint. TCP/SCTP endpoints are not projected because the shared helper is
UDP-only; they remain `UNAVAILABLE`.

## Explicit non-inferences

- An observed QCI 1 rule does not prove a QCI 1 dedicated bearer exists.
- A Gx bandwidth value does not prove measured throughput.
- A flow definition does not prove RTP ownership or delivery.
- QoS or flow evidence never becomes a bearer, media or call verdict.
