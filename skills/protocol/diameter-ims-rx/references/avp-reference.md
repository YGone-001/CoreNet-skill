# Rx AVP reference

Identity is `(AVP Code, Vendor-ID, Vendor-Specific flag)`, never Code alone.
Vendor `10415` is 3GPP; vendor `13019` is a separate namespace. Base AVPs use no
vendor and no Vendor-Specific flag.

The reviewed vocabulary is taken from the 3GPP TS 29.214 Rx AVP table for
Release 19 together with RFC 6733 base AVPs. The local review pins Release 19
semantics; it does not claim that every clause of TS 29.214 has been reviewed.
A numeric code outside this table, or a matching code in another vendor
namespace, is preserved as unreviewed and is never assigned Rx meaning.

## Base AVPs (no vendor)

| Code | Name | Type | Grouped | Applicability | Privacy | Value policy |
| --- | --- | --- | --- | --- | --- | --- |
| 263 | Session-Id | UTF8String | no | all | sensitive | presence only |
| 268 | Result-Code | Unsigned32 | no | all answers | public | reviewed result namespace |
| 297 | Experimental-Result | Grouped | yes | all answers | public | decoded children only |
| 298 | Experimental-Result-Code | Unsigned32 | no | inside 297 | public | reviewed 3GPP namespace |
| 264 | Origin-Host | DiameterIdentity | no | all | sensitive | presence only |
| 296 | Origin-Realm | DiameterIdentity | no | all | sensitive | presence only |
| 283 | Destination-Realm | DiameterIdentity | no | all | sensitive | presence only |
| 293 | Destination-Host | DiameterIdentity | no | optional | sensitive | presence only |
| 277 | Auth-Session-State | Enumerated | no | AAR, STR | public | reviewed enumeration |
| 285 | Re-Auth-Request-Type | Enumerated | no | RAR | public | reviewed enumeration |
| 295 | Termination-Cause | Enumerated | no | STR | public | reviewed enumeration |
| 279 | Failed-AVP | Grouped | yes | negative answers | mixed | decoded children only |

## 3GPP AVPs (Vendor-ID 10415)

| Code | Name | Type | Grouped | Parent | Applicability | Privacy | Value policy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 443 | Subscription-Id | Grouped | yes | AAR, STR | sensitive | presence and child structure only |
| 444 | Subscription-Id-Data | UTF8String | no | 443 | sensitive | never published |
| 450 | Subscription-Id-Type | Enumerated | no | 443 | sensitive | presence only |
| 500 | Abort-Cause | Enumerated | no | ASR | public | reviewed enumeration |
| 501 | Access-Network-Charging-Address | Address | no | AAR | sensitive | presence only |
| 502 | Access-Network-Charging-Identifier | Grouped | yes | AAR | public | child structure only |
| 503 | Access-Network-Charging-Identifier-Value | OctetString | no | 502 | operator-private | presence only |
| 504 | AF-Application-Identifier | OctetString | no | AAR | operator-private | presence only |
| 505 | AF-Charging-Identifier | OctetString | no | AAR | operator-private | presence only |
| 507 | Flow-Description | IPFilterRule | no | 508/519 | sensitive | direction and capture-scoped HMAC endpoint references only |
| 509 | Flow-Number | Unsigned32 | no | 508/519 | public | reviewed integer |
| 510 | Flows | Grouped | yes | 502 | public | child structure only |
| 511 | Flow-Status | Enumerated | no | 517/519 | public | reviewed enumeration |
| 512 | Flow-Usage | Enumerated | no | 517/519 | public | reviewed enumeration |
| 513 | Specific-Action | Enumerated | no | AAR, RAR | public | reviewed enumeration |
| 515 | Max-Requested-Bandwidth-DL | Unsigned32 | no | 517/519 | public | reviewed integer |
| 516 | Max-Requested-Bandwidth-UL | Unsigned32 | no | 517/519 | public | reviewed integer |
| 517 | Media-Component-Description | Grouped | yes | AAR, RAR | public | child structure only |
| 518 | Media-Component-Number | Unsigned32 | no | 517 | public | reviewed integer |
| 519 | Media-Sub-Component | Grouped | yes | 517 | public | child structure only |
| 520 | Media-Type | Enumerated | no | 517 | public | reviewed enumeration |
| 521 | RR-Bandwidth | Unsigned32 | no | 517/519 | public | reviewed integer |
| 522 | RS-Bandwidth | Unsigned32 | no | 517/519 | public | reviewed integer |
| 524 | Codec-Data | OctetString | no | 517 | sensitive | presence only |
| 525 | Service-URN | OctetString | no | 526 | operator-private | presence only |
| 526 | Acceptable-Service-Info | Grouped | yes | AAR, AAA | public | child structure only |
| 527 | Service-Info-Status | Enumerated | no | 526 | public | reviewed enumeration |
| 528 | MPS-Identifier | OctetString | no | AAR | operator-private | presence only |
| 628 | Supported-Features | Grouped | yes | AAR | public | child structure only |

## Vendor 13019

`Reservation-Priority` (Code 458) is carried by Vendor-ID `13019` in the observed
corpus. It is preserved as a separate vendor namespace and is never classified as a
3GPP AVP merely because a numeric Code resembles a 3GPP AVP. Its value is
presence-only.

## Grouped structure

- `Media-Component-Description` (517) contains `Media-Component-Number`,
  `Media-Type`, bandwidth AVPs, `Codec-Data` and one or more
  `Media-Sub-Component` values.
- `Media-Sub-Component` (519) contains `Flow-Number`, `Flow-Description`,
  `Flow-Status`, `Flow-Usage` and bandwidth AVPs.
- `Flows` (510) is the Gx-style flow container; Rx media evidence is normally
  carried through 517/519.
- Child relationships are published only when Diameter Core reports
  `grouping_status = DECODED`. An undecoded grouped AVP is published as
  structure-not-proven, never inferred from AVP order.

## Reviewed enumerations

Abort-Cause (500): 0 BEARER_RELEASED, 1 INSUFFICIENT_SERVER_RESOURCES,
2 INSUFFICIENT_BEARER_RESOURCES, 3 PS_TO_CS_HANDOVER,
4 SPONSORED_DATA_CONNECTIVITY_DISALLOWED.

Flow-Status (511): 0 ENABLED-UPLINK, 1 ENABLED-DOWNLINK, 2 ENABLED, 3 DISABLED,
4 REMOVED.

Flow-Usage (512): 0 NO_INFORMATION, 1 RTCP, 2 AF_SIGNALLING.

Specific-Action (513): reviewed subset 1, 2, 3, 4, 5, 6, 12.

Media-Type (520): 0 AUDIO, 1 VIDEO, 2 DATA, 3 APPLICATION, 4 CONTROL, 5 TEXT,
6 MESSAGE.

Termination-Cause (295): 0-7 base Diameter termination causes.

Re-Auth-Request-Type (285): 0 AUTHORIZE_ONLY, 1 AUTHORIZE_AUTHENTICATE.

Service-Info-Status (527): 0 FINAL_SERVICE_INFORMATION,
1 PRELIMINARY_SERVICE_INFORMATION.

An unlisted numeric value keeps its numeric code and receives no invented name.
