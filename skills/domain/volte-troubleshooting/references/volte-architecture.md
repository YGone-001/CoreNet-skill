# VoLTE Architecture

## Planes and interfaces

| Plane | Interfaces | Main evidence |
| --- | --- | --- |
| IMS signaling | Gm (UE–P-CSCF), Mw (P/I/S-CSCF) | SIP REGISTER, INVITE, PRACK, ACK, BYE |
| IMS policy | Rx (P-CSCF–PCRF) | AAR/AAA, RAR/RAA, ASR/ASA, STR/STA |
| EPC policy | Gx (PCEF–PCRF) | CCR/CCA, RAR/RAA, Charging-Rule-Install/Report |
| EPC control | S11, S5/S8 | Create/Update/Delete Bearer, cause codes |
| Access | S1-MME, NAS-EPS | E-RAB Setup, bearer activation |
| User plane | S1-U, S5/S8-U | GTP-U outer/inner flows, TEID, QFI |

## Network-element responsibilities

- **P-CSCF**: first IMS contact, SIP routing, Rx authorization toward the PCRF.
- **I-CSCF**: S-CSCF selection for terminating/registration routing.
- **S-CSCF**: registration state, authentication, service invocation.
- **PCRF**: policy decision for Rx/Gx; its internal decision is never observed.
- **PCEF/PGW**: bearer binding, Gx reporting, enforcement (enforcement itself
  requires user-plane evidence).
- **MME**: EPS bearer activation, E-RAB setup, NAS signaling.
- **SGW/PGW**: S1-U/S5-S8-U GTP-U endpoints and tunnel generation.
- **HSS**: subscription profile and Cx/Dx authentication data.

## Expected VoLTE signaling order (high level)

```text
REGISTER -> 401 challenge -> authorized REGISTER -> 200 OK
INVITE -> 100 Trying -> 183 Session Progress -> PRACK -> 200 PRACK
       -> 180 Ringing -> 200 OK INVITE -> ACK
Rx AAR/AAA authorizes media; Gx installs PCC rules
Create Bearer Request -> Response; E-RAB Setup; NAS bearer activation
RTP flows over the dedicated QCI 1 bearer
BYE -> 200 OK; Rx STR/STA; bearer release
```

Ordering is expected behavior, not a verdict. A capture may start mid-procedure
or omit an interface.

## Identity map

| Identity | Scope | Not to confuse with |
| --- | --- | --- |
| IMPI/IMPU | IMS subscription | SIP Call-ID |
| Call-ID + tags | SIP Dialog | IMS session or bearer |
| Linked EBI | Default bearer of a PDN connection | Assigned dedicated bearer EBI |
| Bearer Context EBI | Requested dedicated bearer | Globally unique identity |
| TEID | One tunnel direction and endpoint pair | Global tunnel identity |
| Session-Id | Diameter session | SIP Call-ID |

## Capture-vantage limits

A single capture point sees only the interfaces crossing that point. Missing Rx,
Gx, S1-U or RTP at that point may mean the traffic took another path, not that
the procedure failed. Always state the capture location and its visibility.
