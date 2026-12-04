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
- The EPS bearer identity field is four bits and never carries a value above 15.
- EBI 0 means unassigned. 5–15 are conventional assignable values.
- 1–4 are the fifteen-bearer extended range. They are assignable only when the
  applicable UE and MME capability is supported; the capability never creates a
  value above 15.
- An observed 1–4 value stays observed but remains an unqualified candidate
  until that capability evidence exists. It must not be promoted to an
  established identity from the value alone.
- A value above 15, or a malformed value, is invalid and is never an extended
  identity.
- An EBI is never globally unique; it is capture-local and transaction-scoped.

## Cause interpretation

| Cause | Meaning | Next local check |
| --- | --- | --- |
| 70 | Mandatory IE missing | Inspect the Create Bearer Request IEs |
| 77 | Syntactic errors in packet filter(s) | Inspect the TFT packet filters |

An observed non-zero cause is a protocol-level negative outcome even when
downstream ownership is unresolved. Do not invent the exact missing IE or
malformed field.

Keep these dimensions separate:

- message-level outcome versus per-bearer item outcome;
- accepted, partially accepted and rejected items in the same message;
- an explicit protocol rejection versus missing relationship proof;
- an unknown cause, which keeps its numeric code and has no reviewed name;
- a missing procedure observation, which is missing evidence, not a rejection.

## Expected behavior

Create Bearer Request → Response; E-RAB Setup; NAS bearer activation. A
successful GTPv2-C response is not proof of NAS activation or user-plane
delivery. An E-RAB setup outcome and a NAS bearer activation outcome are
independent observations even when they belong to the same voice-bearer flow. A
NAS bearer activation reject is an explicit NAS outcome; it does not by itself
prove that the MME or the core network caused it. A missing procedure is
reported as not observed, never as a locally inferred timeout.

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
