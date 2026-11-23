# Rx standards and review boundary

## Principal specification

- 3GPP TS 29.214, *Policy and charging control over Rx reference point*.
- RFC 6733, *Diameter Base Protocol*.
- 3GPP TS 29.213 (PCC signalling flows) for procedure context only.

## What is verified here

- Rx Application-ID `16777236`.
- Command codes 265 (AA), 258 (Re-Auth), 274 (Abort-Session), 275
  (Session-Termination) and their Request/Answer names.
- AVP code, Vendor-ID, data type and grouped status for the reviewed vocabulary
  in `avp-reference.md`, checked against the locally installed Wireshark Diameter
  dictionary where it exposes a name and against the reviewed TS 29.214 table.
  A dictionary name alone is not treated as proof of Rx semantics.
- Base `Result-Code` names and the reviewed Rx 3GPP `Experimental-Result` codes
  5061-5068.

## What is NOT claimed

- Full 3GPP Release 19 conformance.
- A clause-by-clause normative crosswalk for every Rx AVP or procedure.
- Any PCRF, P-CSCF, AF or vendor implementation behaviour.
- Any bearer, RTP, QoS, audio or call verdict.

The review is deliberately bounded to the vocabulary and result set implemented
in this Skill. Unreviewed AVPs and result codes retain their numeric identity and
are never assigned invented Rx semantics.