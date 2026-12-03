# Gx standards and review boundary

## Principal specification

- 3GPP TS 29.212, *Policy and Charging Control (PCC); Reference points*.
- RFC 6733, *Diameter Base Protocol*.
- 3GPP TS 23.203 for PCC architecture context, and 3GPP TS 29.213 for procedure
  context only.

## Retrieved baseline

- Document: ETSI TS 129 212 V19.1.0 (2026-02), Release 19.
- Source: `https://www.etsi.org/deliver/etsi_ts/129200_129299/129212/19.01.00_60/ts_129212v190100p.pdf`
- PDF SHA-256: `fa28d29127f0f3694bc6141c6a8e6d25607d15feb81b44a15911ebf4458213a3`
- Retrieved: 2026-12-03, as a separate authoring-time activity. Packet analysis
  remains fully offline and never retrieves a specification.

## Clauses actually reviewed

| Clause | Subject | Used for |
| --- | --- | --- |
| 5.1 | Protocol support | Gx Application-ID `16777238`, 3GPP Vendor-ID `10415` |
| 5.6.2 | CC-Request (CCR) Command | Command-Code 272, request AVP set |
| 5.6.4 | Re-Auth-Request (RAR) Command | Command-Code 258, rule push evidence |
| 5.3.1-5.3.6 | Bearer-Usage, Charging-Rule-Install/Remove/Definition, Charging-Rule-Base-Name/Name | rule instruction vocabulary |
| 5.3.7, 5.3.9-5.3.11 | Event-Trigger, Offline, Online, Precedence | reviewed scalar vocabulary |
| 5.3.16-5.3.20 | QoS-Information, QoS-Class-Identifier, Charging-Rule-Report, PCC-Rule-Status, Bearer-Identifier | QoS and rule-report vocabulary |
| 5.3.23, 5.3.25-5.3.27 | Bearer-Control-Mode, Guaranteed-Bitrate, IP-CAN-Type | reviewed scalar vocabulary |
| 5.3.31-5.3.32 | RAT-Type, Allocation-Retention-Priority | QoS and access evidence |
| 5.3.38-5.3.40 | Rule-Failure-Code, APN-Aggregate-Max-Bitrate | rule failure and APN bandwidth |
| 5.3.53 | Flow-Information | flow grouping and Flow-Direction requirement |
| 5.3.65 | Flow-Direction | UNSPECIFIED, DOWNLINK, UPLINK, BIDIRECTIONAL |
| RFC 6733 | Result-Code | reviewed base result names and class ranges |

## What is NOT claimed

- Full 3GPP Release 19 conformance.
- A clause-by-clause normative crosswalk for every Gx AVP or procedure.
- A review of every Rx, Gy/Ro, Npcf or other 3GPP application in TS 29.212.
- Any PCRF, PCEF, P-GW, BNG or vendor implementation behaviour.
- Any rule-enforcement, bearer, media-delivery or call verdict.

Unreviewed AVPs and result codes retain their numeric identity and are never
assigned invented Gx semantics.
