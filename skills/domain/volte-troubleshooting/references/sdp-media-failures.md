# SDP and Media-Negotiation Failures

Scenario ID: `SDP_MEDIA_NEGOTIATION`

## Recognizable symptoms

- Call connects but media does not flow.
- Codec mismatch, no common payload type, or disabled media.
- Advertised media address or port does not match observed traffic.
- IPv4/IPv6 interworking issues.
- One-way audio with a valid SDP exchange.

## Interfaces and elements

Gm, Mw, SDP endpoints, media relay (for example RTPengine), P-CSCF.

## Expected behavior

- Offer/Answer exchange with compatible media type, payload types and direction.
- Each side sends to the address and port it received.
- An accepted media section has a direction that permits the observed flow.
- A relay may rewrite the advertised address and port.

## Evidence to inspect

- SDP media sections, connection address, port, payload types, direction.
- Offer/Answer references and the Dialog branch that owns them.
- Observed RTP source streams and their endpoint references.
- Relay control-plane and media-plane evidence where available.

## Interpretation

- A valid SDP exchange is not proof of media delivery.
- A missing RTP observation at one vantage point is missing evidence.
- Codec mismatch is an SDP-level incompatibility, not a network fault.
- Advertised address mismatch can indicate relay rewriting or misconfiguration.
- Direction `inactive` or `sendonly` restricts the expected flow.

## Alternative explanations

- Relay address rewriting or interface selection.
- Firewall or routing dropping the media path.
- Wrong advertised address family.
- Capture at a point that does not see the media path.
- Endpoint not sending media.

## Discriminating checks

- Do both sides advertise compatible payload types?
- Does the observed RTP endpoint match the negotiated address/port?
- Is the direction compatible with the observed flow?
- Is a relay expected, and which interface does it use?
- Is the capture point on the media path?

## Counterexamples

- A valid Offer/Answer does not prove two-way audio.
- A private address in SDP is not automatically an error; a relay may rewrite it.
- IPv4/IPv6 mismatch is a hypothesis until the relay and route are observed.

## Safe local commands and remediation

Read-only: inspect SDP artifacts, `ip -br addr`, `ip route`, `ip -6 route`.
Conditional remediation: correct advertised address, relay interface or routing.
Verify with observed RTP in both directions.
