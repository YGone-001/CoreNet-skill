# Rx result semantics

Five result dimensions are kept independent:

1. Diameter header error flag (`E` bit).
2. Base `Result-Code` (268).
3. 3GPP `Experimental-Result` (297, child 298, Vendor-ID 10415).
4. Application result (the reviewed outcome derived from the above).
5. Diameter Core transaction status (matched, open, response-only, ambiguous).

## Base Result-Code

Reviewed names: 2001 DIAMETER_SUCCESS, 2002 DIAMETER_LIMITED_SUCCESS, 5001
DIAMETER_USER_UNKNOWN, 5002 DIAMETER_UNKNOWN_SESSION_ID, 5003
DIAMETER_AUTHORIZATION_REJECTED, 5004 DIAMETER_INVALID_AVP_VALUE, 5005
DIAMETER_MISSING_AVP, 5006 DIAMETER_RESOURCES_EXCEEDED, 5007
DIAMETER_CONTRADICTING_AVPS, 5008 DIAMETER_AVP_NOT_ALLOWED, 5009
DIAMETER_AVP_OCCURS_TOO_MANY_TIMES, 5010 DIAMETER_NO_COMMON_APPLICATION, 5011
DIAMETER_UNSUPPORTED_VERSION, 5012 DIAMETER_UNABLE_TO_COMPLY.

Classification: 2xxx SUCCESS, 3xxx PROTOCOL_ERROR, 4xxx TRANSIENT_FAILURE,
5xxx PERMANENT_FAILURE, otherwise UNKNOWN. An unreviewed code keeps its numeric
identity and name `null`.

## 3GPP Experimental-Result

Reviewed Rx codes (Vendor-ID 10415), all permanent failures:

- 5061 DIAMETER_INVALID_SERVICE_INFORMATION
- 5062 DIAMETER_FILTER_RESTRICTIONS
- 5063 DIAMETER_REQUESTED_SERVICE_NOT_AUTHORIZED
- 5064 DIAMETER_DUPLICATED_AF_SESSION
- 5065 DIAMETER_IP_CAN_SESSION_NOT_AVAILABLE
- 5066 DIAMETER_UNAUTHORIZED_NON_EMERGENCY_SESSION
- 5067 DIAMETER_UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY
- 5068 DIAMETER_TEMPORARY_NETWORK_FAILURE

An experimental result whose Vendor-ID is not 10415 keeps a vendor-specific
namespace and is never mapped to a 3GPP name.

The numeric value alone never selects the namespace. `5065` in the base
`Result-Code` space is an unreviewed base permanent failure with no reviewed
name; only `5065` inside a 3GPP `Experimental-Result` (Vendor-ID 10415) is
`DIAMETER_IP_CAN_SESSION_NOT_AVAILABLE`. The same value under another vendor
stays vendor-specific. A dual response keeps the base and experimental
classifications independent, and an experimental permanent failure is reported
as an experimental rejection rather than rewritten into the base namespace.

## Dual results

A response that carries both a base `Result-Code` and a 3GPP
`Experimental-Result` is preserved as `DUAL_BASE_AND_EXPERIMENTAL`. It is not
automatically a contradiction. Duplicate distinct values in the same namespace
are `DUPLICATE`.

## Non-assertions

- A 2001 is an observed Diameter success response.
- It does not prove QoS installation, dedicated bearer establishment, RTP
  delivery or audio success.
- The header error flag is preserved independently of the result code.