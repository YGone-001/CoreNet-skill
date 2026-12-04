# GTP-U, RTP and VoLTE Media Failures

Scenario IDs: `GTP_U_USER_PLANE`, `RTP_MEDIA`, `BOTH_WAY_NO_AUDIO`,
`ONE_WAY_AUDIO`, `IPV4_IPV6_MEDIA`

## Recognizable symptoms

- Both parties have no audio.
- One-way audio.
- Audio stops after an initially working call.
- Signaling succeeds but RTP is not observed.
- RTP is observed at only one capture vantage point.
- Multiple RTP streams or relay address rewriting.
- IPv6 UE with an IPv4 media service.

## GTP-U evidence

- Directed stream identity: capture, outer source/destination, TEID.
- Tunnel generation from an accepted response F-TEID and lifecycle subject.
- Inner IP/UDP flow from structured decoder evidence only.
- QFI and sequence evidence as observations, never delivery proof.

## RTP evidence

- RTP source stream with SSRC reference and endpoint references.
- First/last observed frames and packet counts.
- Sequence discontinuity is a candidate, never confirmed packet loss.
- RTCP values are receiver-reported; jitter in milliseconds requires a proven
  clock rate and source association.

## Interpretation ladder

| Level | Evidence | Does not prove |
| --- | --- | --- |
| Media packet observation | Bytes observed at the capture point | RTP identification |
| RTP identification | Valid RTP stream | Media ownership |
| Media ownership | Tunnel/inner-flow to RTP correspondence | Delivery to the receiver |
| Directional RTP evidence | Observed packets in one direction | Two-way audio |
| Receiver delivery | Independent receiver-side evidence | Successful decoding |
| Audible audio | Verified playback | MOS or quality |

## Both-way no-audio

Check SDP Offer/Answer, Rx/Gx authorization, dedicated bearer, tunnel generation,
inner flow, RTP in both directions, relay path and capture vantage. A missing RTP
observation at the capture point is not a proven network failure.

## One-way audio

Check direction-specific SDP attributes, each direction's RTP, relay interface
selection, address-family mapping, firewall/routing asymmetry and the capture
location. Do not assume NAT or relay mapping without evidence.

## Audio stops after working

Check bearer or tunnel lifecycle changes, re-INVITE/UPDATE, relay session
changes, route changes and packet observations around the transition. A BYE is
not required for media to stop.

## IPv4/IPv6 interworking

Check SDP address families, relay bridging, routing tables, endpoint selection
and observed inner/outer flows. An IPv6 UE with an IPv4 service may require a
relay; do not assume the mapping.

## Safe checks

Read-only: `ip -br addr`, `ip route`, `ip -6 route`, socket inventory, existing
capture review. Active capture or traffic generation is Category B and requires
authorization. Never generate real calls automatically.

## Unsupported conclusions

No MOS, audio quality, successful playback, end-to-end delivery, two-way audio or
call success from packet evidence alone.
