# Troubleshooting Workflow

## Investigation sequence

1. Restate the reported symptom and separate user assumptions from facts.
2. Establish the deployment architecture and the observed interfaces.
3. State the expected procedure and the evidence each stage should leave.
4. Select the applicable boundaries: registration, SIP signaling, SDP, Rx, Gx,
   dedicated bearer, E-RAB/NAS, GTP-U, RTP, relay/endpoint, Linux transport,
   local application/configuration.
5. Record each boundary independently as observed success, observed failure,
   observed unresolved, missing, ambiguous, unsupported, contradictory or not
   applicable.
6. Evaluate claim connectivity. A cross-layer claim requires one connected
   witness component that covers every required family.
7. List missing evidence and candidate relationships without promoting them.
8. Form hypotheses with supporting evidence, counterevidence, missing evidence
   and a discriminating local check.
9. Recommend remediation only when the cause is supported. Otherwise label it
   conditional.
10. Define how to verify the fix.

## Boundary rules

- A successful earlier boundary never establishes a later boundary.
- A missing later boundary never proves that boundary failed.
- An observed negative result is attributed to a call only with established
  ownership.
- Protocol outcome and relationship ownership stay independent.
- No internal PCRF, PCEF, IMS or UE decision is inferred unless observed.

## Finding record

Every material finding retains:

- finding reference and scenario;
- observation status (`OBSERVED`, `DERIVED`, `MISSING`, `UNRESOLVED`,
  `CONTRADICTORY`, `UNSUPPORTED`, `NOT_APPLICABLE`);
- affected network element or boundary;
- source artifacts and source frames where available;
- relationship scope;
- supporting evidence, contradicting evidence and missing proof;
- hypotheses with a discriminating check;
- next diagnostic checks and unsupported conclusions.

## Output structure

1. Executive conclusion: what is established, what remains uncertain, the most
   useful investigation boundary.
2. User symptoms and assumptions.
3. Expected protocol behavior.
4. Actual evidence: verified observations, artifacts, frames, established
   relationships, explicit negative outcomes.
5. Hypotheses and discriminating checks.
6. Local diagnostic procedure: ordered commands, expected observations,
   privilege and safety classification.
7. Conditional remediation.
8. Verification.
9. Evidence limitations.

## Evidence status vocabulary

| Status | Meaning |
| --- | --- |
| `OBSERVED` | Directly visible in an accepted artifact |
| `DERIVED` | Deterministically computed from accepted evidence |
| `MISSING` | Required evidence was not observed |
| `UNRESOLVED` | Evidence exists but the outcome or owner is not decisive |
| `CONTRADICTORY` | Accepted evidence conflicts |
| `UNSUPPORTED` | Outside the supported knowledge or evidence contract |
| `NOT_APPLICABLE` | The boundary does not apply to this deployment |

## Common false positives

- A 401 is a challenge, not a confirmed authentication failure.
- A 200 OK INVITE response is not audio.
- A Diameter 2xxx is not bearer establishment.
- A Gx rule instruction is not enforcement.
- A valid SDP exchange is not media delivery.
- A missing RTP observation is not a proven network failure.
- Endpoint equality is flow compatibility, not policy ownership.
- One capture vantage point cannot prove end-to-end delivery or one-way audio.

## When to stop

Stop at a supported failure boundary when the evidence cannot discriminate
between hypotheses. State the missing evidence and the next local check instead
of selecting a cause by plausibility alone.
