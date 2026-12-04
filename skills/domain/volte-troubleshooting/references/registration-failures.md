# IMS Registration Failures

Scenario ID: `IMS_REGISTRATION`

## Recognizable symptoms

- REGISTER receives 401 or 407.
- Authorized REGISTER receives 403, 500 or 503.
- Repeated challenges without a successful authentication.
- Registration appears to hang with no final response.
- De-registration or re-registration fails.

## Interfaces and elements

Gm (UE–P-CSCF), Mw (P/I/S-CSCF), Cx/Dx (I-CSCF/S-CSCF–HSS), optional IPsec.

## Expected behavior

1. Initial REGISTER.
2. 401/407 challenge with a supported mechanism.
3. Authorized REGISTER with incremented CSeq and credentials.
4. 200 OK with the registered contact and expiration.
5. Optional Cx/Dx authentication exchange associated with the registration.

## Common evidence

- SIP REGISTER transactions and final responses.
- Challenge and retry identity (Call-ID, From-tag, CSeq).
- Cx/Dx UAR/UAA, SAR/SAA, MAR/MAA evidence.
- Transport reachability and IPsec availability if observed.

## Interpretation

- A 401/407 is an authentication challenge, not an authentication failure.
- A later authorized REGISTER is a retry only when the challenge response
  precedes it, the identity is compatible and the CSeq increases.
- A 403 is an observed negative outcome. It does not by itself identify the
  rejecting element or the subscriber's real state.
- A missing final response is missing evidence; it is not a locally inferred
  timeout.

## Alternative explanations

- Wrong or unsupported credentials.
- Subscriber not provisioned or barred.
- S-CSCF selection or routing failure.
- IPsec security association failure.
- Capture started after the final response.

## Discriminating checks

- Does the retry carry authorization after the challenge?
- Does CSeq increase for the authorized REGISTER?
- Is the response bound to the request transaction?
- Is a Cx/Dx exchange associated with this registration identity?
- Is a final response present outside the capture window?

## Counterexamples

- Two hops of one REGISTER observed at different points are not two attempts.
- A 401 followed by a successful authorized REGISTER is normal.
- A 403 with no Cx/Dx does not prove an HSS rejection.

## Safe local commands

Read-only: inspect a local SIP log or existing capture. See
`linux-diagnostic-playbook.md`. Do not restart IMS services without
authorization.

## Conditional remediation

Conditional on evidence: correct subscriber provisioning, repair IPsec, correct
routing or credentials. Verify with a fresh REGISTER and an observed 200 OK.
