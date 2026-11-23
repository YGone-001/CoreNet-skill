# Privacy

## Never published

- Session-Id (263) value.
- Subscription-Id (443), Subscription-Id-Type (450) and Subscription-Id-Data
  (444) values.
- IMSI, IMPI, IMPU or MSISDN.
- Origin-Host (264), Origin-Realm (296), Destination-Host (293) and
  Destination-Realm (283) values.
- Flow-Description (507) original endpoint addresses and ports.
- Codec-Data (524) content.
- Authentication material or operator-private AVP payloads.

## How privacy is preserved

- Protected AVPs are presence-only (`PRESENT_REDACTED`); no value is copied into
  the analysis.
- Flow-Description is inspected internally only to derive direction, protocol and
  capture-scoped HMAC endpoint references. The raw rule, address and port are
  never emitted.
- Endpoint references use the versioned `sdp-rtp` capture-scoped HMAC
  construction, so they are comparable with SDP/RTP evidence without revealing
  the endpoint.
- No persistent identity hash and no reversible pseudonym is produced.
- No Session-Id to SIP Call-ID join and no subscriber identity bridge is
  attempted.
- Error messages never include a protected value.

## Intermediate artifacts

The additive `reviewed_value` projection in Diameter Core exists only so a
downstream Skill can compute opaque references. It is an intermediate work
artifact and must never be republished in a user-facing report.