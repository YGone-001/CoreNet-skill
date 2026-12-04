# Rx and Gx Policy Failures

Scenario IDs: `RX_AUTHORIZATION`, `GX_PCC_POLICY`

## Rx recognizable symptoms

- AAR receives a negative AAA.
- AAA 2001 but no observed dedicated bearer.
- RAR/RAA or ASR/ASA with unexpected results.
- Media component or flow is missing or unsupported.

## Rx interpretation

- Application-ID 16777236 identifies Rx.
- Result dimensions are independent: header error flag, base Result-Code, 3GPP
  Experimental-Result, application result and transaction status.
- 2xxx is an observed authorization response; it does not prove bearer
  establishment, RTP delivery or audio.
- 3006 is a redirect indication, not a rejection.
- 1xxx is a multi-round authentication challenge.
- A missing result or a missing answer is missing evidence, not a locally
  inferred timeout.
- 5065 is reviewed only inside a 3GPP Experimental-Result with Vendor-ID 10415,
  where it means `DIAMETER_IP_CAN_SESSION_NOT_AVAILABLE`. A base Result-Code
  5065 is an unreviewed base permanent failure and is never mapped to that name.
  A numeric code without its namespace and vendor stays unknown.
- An unknown or unreviewed code retains its numeric identity; it is never shifted
  onto a neighbouring reviewed meaning.
- Flow-Description `in` is uplink and `out` is downlink (TS 29.214 5.3.8).

## Rx checks

- Is the result in the base or experimental namespace?
- Is a media component or sub-component missing?
- Is the flow direction compatible with the negotiated media?
- Is an Rx flow associated with a unique SDP media candidate?
- Is a dedicated bearer or user-plane observation present?

## Gx recognizable symptoms

- CCR/CCA lifecycle anomaly.
- RAR/RAA result unexpected.
- Charging-Rule-Report indicates failure.
- Rule installation appears successful but no bearer is observed.

## Gx interpretation

- Application-ID 16777238 identifies Gx. A Command-Code 272 under another
  application is not Gx.
- A rule installation instruction is not enforcement.
- A rule-specific failure report is not erased by a transaction-level 2xxx.
- A rule removal instruction is not confirmed resource release.
- QoS evidence is policy evidence, not measured throughput.
- Flow compatibility with Rx is not policy causation or ownership.

## Checks

- Is the transaction successful while a rule report fails?
- Is the rule dynamic or a predefined reference?
- Is QCI/ARP compatible with the observed bearer?
- Is a TFT filter direction-compatible with the Gx flow?
- Is a flow endpoint pair compatible with the Rx flow?

## Counterexamples

- AAA 2001 does not prove a QCI 1 bearer.
- A Gx 2xxx does not prove policy enforcement.
- Equal endpoint pairs do not prove shared policy context.

## Safe commands and remediation

Read-only artifact review. Remediation of PCRF policy or subscriber data is
state-changing and requires explicit authorization and verification.
