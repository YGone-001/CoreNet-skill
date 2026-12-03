# Privacy

## Never published

- Session-Id (263) value.
- Subscription-Id (443), Subscription-Id-Type (450) and Subscription-Id-Data
  (444) values.
- IMSI, IMPI, IMPU or MSISDN.
- Origin-Host (264), Origin-Realm (296), Destination-Host (293) and
  Destination-Realm (283) values.
- Access-Network-Charging-Address (501) and Bearer-Identifier (1020) values.
- Charging-Rule-Name (1005) and Charging-Rule-Base-Name (1004) values.
- Flow-Description (507) addresses and ports.
- Authentication material or operator-private AVP payloads.

## How privacy is preserved

- Protected AVPs are presence-only (`PRESENT_REDACTED`); no value is copied into
  the analysis.
- Session grouping uses the internally projected Session-Id only to assign an
  ordinal capture-scoped session reference.
- Rule names are reduced to `rule-hmac-sha256:v1:<64 hex>` using the local
  key, the capture SHA-256 and a rule/rule-base domain separator.
- Flow-Description is parsed internally only for direction, protocol and
  capture-scoped HMAC endpoint references. The raw rule, address and port are
  never emitted.
- No persistent identity hash and no reversible pseudonym is produced.
- No Session-Id to SIP Call-ID join and no subscriber identity bridge is
  attempted.
- Error messages never include a protected value.

## Intermediate artifacts

Diameter Core keeps two additive internal projections used by this Skill:

- `reviewed_value` for Session-Id (263) to support capture-local session
  grouping;
- `reviewed_value` for Charging-Rule-Name (1004/1005) and Flow-Description (507)
  to compute opaque references.

These are intermediate-work artifacts in the local run directory. The public
`value` field remains `OPAQUE`, and neither projection is republished in a
user-facing report or review package. Intermediate run directories remain local
and outside Git; a raw capture or derived plaintext body is never uploaded.

## Key handling

Only an owner-only 32-byte key file is accepted. Key material is never logged,
published or embedded. Without a key, rule and flow references are
`UNAVAILABLE`; the producer never falls back to a reversible or unkeyed
identity.
