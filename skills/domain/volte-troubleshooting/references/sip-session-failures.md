# SIP Call-Signaling Failures

Scenario ID: `SIP_CALL_SIGNALING`

## Recognizable symptoms

- INVITE receives a non-2xx final response.
- Call connects but later terminates unexpectedly.
- Repeated INVITE, BYE or provisional retransmissions.
- Missing ACK after a 2xx or non-2xx final response.
- Forked branches with different outcomes.

## Interfaces and elements

Gm, Mw, P/I/S-CSCF, application servers, forking proxies.

## Expected behavior

- INVITE → 100 Trying → provisional responses → final response.
- 2xx INVITE requires ACK; non-2xx final response also requires ACK.
- CANCEL terminates an outstanding INVITE with its own 200 and an INVITE 487.
- BYE is a separate transaction inside an established Dialog.

## Reviewed final-response interpretations

| Response | Interpretation |
| --- | --- |
| 401 Unauthorized | Authentication challenge; the expected next step is a new REGISTER or INVITE with credentials, not an authentication failure |
| 407 Proxy Authentication Required | Proxy authentication challenge; the expected next step is a credentialed request to the proxy, not an authentication failure |
| 403 Forbidden | Observed negative outcome; policy or authorization context must be investigated |
| 404 Not Found | Observed negative outcome; routing or user identity context |
| 408 Request Timeout | Observed negative outcome; do not infer a local timer |
| 480 Temporarily Unavailable | Observed negative outcome; availability context |
| 486 Busy Here | Observed negative outcome; busy state is not a network fault |
| 487 Request Terminated | Normal when a matching CANCEL is observed |
| 500 Server Internal Error | Observed negative outcome; server context |
| 503 Service Unavailable | Observed negative outcome; availability or overload context |

## Interpretation rules

- A final response belongs to a request only when the RFC 3261 transaction
  identity agrees. A broad Call-ID/CSeq match is observation-only.
- A matching CANCEL/487 is not a call-processing defect.
- Forked branches keep independent outcomes; one rejected branch does not make a
  successful branch fail.
- A 2xx and ACK prove signaling only, never audio.

## Alternative explanations

- Subscriber or service policy rejection.
- Routing or S-CSCF selection error.
- Endpoint unavailability or busy state.
- Missing ACK or route-set failure.
- Capture loss, not a missing message.

## Discriminating checks

- Is the final response bound to the INVITE transaction?
- Is a CANCEL present with its own 200?
- Which branch produced each outcome?
- Is ACK present in the expected direction?
- Does a BYE originate from the expected endpoint?

## Counterexamples

- A 487 with no CANCEL is not automatically normal.
- A long call duration alone does not prove a timer expiry.
- Repeated retransmissions do not prove packet loss without transport evidence.

## Safe local commands and remediation

Inspect existing captures or logs read-only. Correct routing or policy only with
authorization. Verify with a fresh call and complete transaction/Dialog evidence.
