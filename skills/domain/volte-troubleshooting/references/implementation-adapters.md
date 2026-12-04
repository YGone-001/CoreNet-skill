# Implementation-Specific Knowledge Adapters

This file is optional guidance. It never redefines standards behavior. Do not
assume the deployed version, process name, module name, configuration path,
interface name or control socket.

## Open5GS

Roles relevant to VoLTE EPC: MME, SGW-C, SGW-U, SMF/PGW-C, UPF/PGW-U, PCRF and
HSS. Investigate:

- EPC session and bearer state through the local control interface and logs.
- Diameter S6a/Gx boundaries and GTP-C/GTP-U boundaries.
- User-plane tunnel endpoints and inner flows.

Discovery steps: list running processes, inspect local unit names, read the
installed configuration and logs. Version-specific log fields and configuration
keys must be verified locally.

## Kamailio IMS

Roles: P-CSCF, I-CSCF, S-CSCF. Investigate:

- SIP routing and transaction/Dialog handling.
- Rx authorization integration with the PCRF.
- RTPengine integration boundaries.

Discovery steps: inspect the running configuration, loaded modules and local
logs. Do not assume a module or route name.

## RTPengine

Investigate:

- Offer/Answer handling and the advertised versus local media endpoint.
- Relay interface selection and media direction.
- Address-family bridging (IPv4↔IPv4, IPv4↔IPv6, IPv6↔IPv6).
- Control-plane command results versus media-plane packet observation.

Discovery steps: inspect the local control socket, process arguments and
version. Kernel versus userspace forwarding is a hypothesis until observed.

## Boundaries

- Implementation behavior is not a normative protocol requirement.
- Do not map a log message directly to a protocol verdict.
- Do not modify a running Open5GS, Kamailio or RTPengine instance in this Skill.
- Version-sensitive commands must be discovered locally; no invented flags or
  hard-coded installation paths.
