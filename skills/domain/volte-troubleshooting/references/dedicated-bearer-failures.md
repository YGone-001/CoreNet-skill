# Dedicated Bearer, E-RAB and NAS Failures

Scenario IDs: `DEDICATED_BEARER`, `ERAB_NAS`

## Recognizable symptoms

- Create Bearer Request without a successful response.
- Cause 70 (Mandatory IE missing) or cause 77 (Syntactic errors in packet
  filter(s)).
- Missing QCI 1 bearer after successful Rx authorization.
- E-RAB setup failure or missing NAS bearer activation.
- Reused or conflicting EBI values.

## Identity semantics

- Linked EBI is the default bearer of the PDN connection.
- Bearer Context EBI is the requested dedicated bearer identity.
- EBI 0 means unassigned; 1–15 is the conventional four-bit space.
- A value outside 1–15 is not a conventional identity. A declared extended
  identity is capability-dependent and is not accepted without explicit
  support.
- An EBI is never globally unique; it is capture-local and transaction-scoped.

## Cause interpretation

| Cause | Meaning | Next local check |
| --- | --- | --- |
| 70 | Mandatory IE missing | Inspect the Create Bearer Request IEs |
| 77 | Syntactic errors in packet filter(s) | Inspect the TFT packet filters |

An observed non-zero cause is a protocol-level negative outcome even when
downstream ownership is unresolved. Do not invent the exact missing IE or
malformed field.

## Expected behavior

Create Bearer Request → Response; E-RAB Setup; NAS bearer activation. A
successful GTPv2-C response is not proof of NAS activation or user-plane
delivery.

## Alternative explanations

- Existing appropriate bearer reuse (absence of a new bearer is not always a
  failure).
- Missing capture coverage of the response or access interface.
- TFT filter incompatibility or QoS mismatch.
- Policy not installed or not enforced.

## Discriminating checks

- Does the request carry a valid Bearer Context EBI?
- Is the Linked EBI being mistaken for the assigned EBI?
- Do TFT filters direction-match the Gx flow?
- Is the response accepted with an interface-1 F-TEID?
- Is an E-RAB or NAS activation observed?
- Is a suitable existing bearer already present?

## Counterexamples

- A Linked EBI of 6 does not assign EBI 6 to the new bearer.
- A transaction-level rejection does not identify the PCRF decision.
- Missing RTP is not caused by a bearer cause without ownership.

## Safe commands and remediation

Read-only artifact and log review. Correcting TFT filters, QoS or subscriber
configuration is state-changing and requires authorization. Verify with a fresh
bearer procedure and observed access activation.
