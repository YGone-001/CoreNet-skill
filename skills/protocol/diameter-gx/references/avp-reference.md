# Gx AVP reference

Identity is `(AVP Code, Vendor-ID, Vendor-Specific flag)`, never Code alone.
Vendor `10415` is 3GPP; base / Credit-Control AVPs use no vendor and no
Vendor-Specific flag. A numeric code outside this table, or a matching code in
another vendor namespace, is preserved as unreviewed and never given Gx meaning.

## Base / Credit-Control AVPs (no vendor)

| Code | Name | Type | Grouped | Privacy | Value policy |
| --- | --- | --- | --- | --- | --- |
| 263 | Session-Id | UTF8String | no | sensitive | internal session grouping only |
| 258 | Auth-Application-Id | Unsigned32 | no | public | reviewed integer |
| 268 | Result-Code | Unsigned32 | no | public | reviewed result namespace |
| 297 | Experimental-Result | Grouped | yes | public | decoded children only |
| 298 | Experimental-Result-Code | Unsigned32 | no | public | numeric namespace |
| 264 | Origin-Host | DiameterIdentity | no | sensitive | presence only |
| 296 | Origin-Realm | DiameterIdentity | no | sensitive | presence only |
| 283 | Destination-Realm | DiameterIdentity | no | sensitive | presence only |
| 293 | Destination-Host | DiameterIdentity | no | sensitive | presence only |
| 277 | Auth-Session-State | Enumerated | no | public | reviewed enumeration |
| 279 | Failed-AVP | Grouped | yes | public | decoded children only |
| 281 | Error-Message | UTF8String | no | public | presence only |
| 294 | Error-Reporting-Host | DiameterIdentity | no | sensitive | presence only |
| 285 | Re-Auth-Request-Type | Enumerated | no | public | reviewed enumeration |
| 295 | Termination-Cause | Enumerated | no | public | reviewed enumeration |
| 415 | CC-Request-Number | Unsigned32 | no | public | reviewed integer |
| 416 | CC-Request-Type | Enumerated | no | public | reviewed enumeration |
| 432 | Rating-Group | Unsigned32 | no | public | reviewed integer |
| 439 | Service-Identifier | Unsigned32 | no | public | reviewed integer |
| 443 | Subscription-Id | Grouped | yes | sensitive | presence and child structure only |
| 444 | Subscription-Id-Data | UTF8String | no | sensitive | never published |
| 450 | Subscription-Id-Type | Enumerated | no | sensitive | presence only |

## 3GPP AVPs (Vendor-ID 10415)

| Code | Name | Type | Grouped | Parent | Privacy | Value policy |
| --- | --- | --- | --- | --- | --- | --- |
| 501 | Access-Network-Charging-Address | Address | no | CCR | sensitive | presence only |
| 507 | Flow-Description | IPFilterRule | no | 1058 | sensitive | bounded parse, HMAC endpoints only |
| 509 | Flow-Number | Unsigned32 | no | 1058 | public | reviewed integer |
| 511 | Flow-Status | Enumerated | no | 1003 | public | reviewed enumeration |
| 515 | Max-Requested-Bandwidth-DL | Unsigned32 | no | 1016 | public | reviewed integer |
| 516 | Max-Requested-Bandwidth-UL | Unsigned32 | no | 1016 | public | reviewed integer |
| 1000 | Bearer-Usage | Enumerated | no | CCR | public | reviewed enumeration |
| 1001 | Charging-Rule-Install | Grouped | yes | CCA/RAR | public | child structure only |
| 1002 | Charging-Rule-Remove | Grouped | yes | CCA/RAR | public | child structure only |
| 1003 | Charging-Rule-Definition | Grouped | yes | 1001 | public | child structure only |
| 1004 | Charging-Rule-Base-Name | UTF8String | no | 1001/1002/1018 | sensitive | capture-scoped HMAC only |
| 1005 | Charging-Rule-Name | OctetString | no | 1001/1002/1003/1018 | sensitive | capture-scoped HMAC only |
| 1006 | Event-Trigger | Enumerated | no | CCR/RAR | public | reviewed enumeration |
| 1008 | Offline | Enumerated | no | CCR | public | reviewed enumeration |
| 1009 | Online | Enumerated | no | CCR | public | reviewed enumeration |
| 1010 | Precedence | Unsigned32 | no | 1003 | public | reviewed integer |
| 1016 | QoS-Information | Grouped | yes | CCR/CCA/RAR/1003 | public | child structure only |
| 1018 | Charging-Rule-Report | Grouped | yes | CCR/CCA/RAR | public | child structure only |
| 1019 | PCC-Rule-Status | Enumerated | no | 1018 | public | reviewed enumeration |
| 1020 | Bearer-Identifier | OctetString | no | CCR/1001/1018 | sensitive | presence only |
| 1023 | Bearer-Control-Mode | Enumerated | no | RAR | public | reviewed enumeration |
| 1025 | Guaranteed-Bitrate-DL | Unsigned32 | no | 1016 | public | reviewed integer |
| 1026 | Guaranteed-Bitrate-UL | Unsigned32 | no | 1016 | public | reviewed integer |
| 1027 | IP-CAN-Type | Enumerated | no | CCR/RAR | public | reviewed enumeration |
| 1028 | QoS-Class-Identifier | Enumerated | no | 1016 | public | reviewed enumeration |
| 1031 | Rule-Failure-Code | Enumerated | no | 1018 | public | reviewed enumeration |
| 1032 | RAT-Type | Enumerated | no | CCR | public | reviewed enumeration |
| 1034 | Allocation-Retention-Priority | Grouped | yes | 1016 | public | child structure only |
| 1040 | APN-Aggregate-Max-Bitrate-DL | Unsigned32 | no | 1016 | public | reviewed integer |
| 1041 | APN-Aggregate-Max-Bitrate-UL | Unsigned32 | no | 1016 | public | reviewed integer |
| 1046 | Priority-Level | Unsigned32 | no | 1034 | public | reviewed integer |
| 1047 | Pre-emption-Capability | Enumerated | no | 1034 | public | reviewed enumeration |
| 1048 | Pre-emption-Vulnerability | Enumerated | no | 1034 | public | reviewed enumeration |
| 1058 | Flow-Information | Grouped | yes | 1003 | public | child structure only |
| 1080 | Flow-Direction | Enumerated | no | 1058 | public | reviewed enumeration |

## Reviewed enumerations

- PCC-Rule-Status (1019): 0 ACTIVE, 1 INACTIVE, 2 TEMPORARILY_INACTIVE.
- Rule-Failure-Code (1031): 1-24 as listed in TS 29.212 clause 5.3.38.
- Flow-Direction (1080): 0 UNSPECIFIED, 1 DOWNLINK, 2 UPLINK, 3 BIDIRECTIONAL.
- QoS-Class-Identifier (1028): reviewed standard QCI values 1-9, 65, 66, 69, 70.
- IP-CAN-Type (1027), RAT-Type (1032), Bearer-Usage (1000), Online (1009) and
  Offline (1008) reviewed subsets.

An unlisted numeric value keeps its numeric code and receives no invented name.
