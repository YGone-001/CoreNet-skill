# Implementation-Specific Knowledge Adapters

This file is optional guidance. It never redefines standards behavior. It uses
role-based terminology and does not assume a product name, version, process name,
module name, configuration path, interface name or control socket.

Discover the deployed implementation locally through its process inventory,
installed configuration, local logs and version output before using any
version-sensitive field or command.

## EPC implementation roles

Relevant roles: MME, SGW-C, SGW-U, SMF/PGW-C, UPF/PGW-U, PCRF and HSS.
Investigate:

- EPC session and bearer state through the local control interface and logs.
- Diameter S6a/Gx boundaries and GTP-C/GTP-U boundaries.
- User-plane tunnel endpoints and inner flows.

Compare the local implementation's log fields and configuration keys against the
reviewed protocol evidence. Do not assume a key or field name.

## IMS SIP implementation roles

Relevant roles: P-CSCF, I-CSCF and S-CSCF. Investigate:

- SIP routing and transaction/Dialog handling.
- Rx authorization integration with the PCRF.
- Media-relay integration boundaries.

Inspect the running configuration, loaded modules and local logs. Do not assume
a module or route name.

## Media relay implementation

Investigate:

- Offer/Answer handling and advertised versus local media endpoint.
- Relay interface selection and media direction.
- Address-family bridging (IPv4↔IPv4, IPv4↔IPv6, IPv6↔IPv6).
- Control-plane command results versus media-plane packet observation.

Inspect the local control socket, process arguments and version. Kernel versus
userspace forwarding is a hypothesis until observed.

## Boundaries

- Implementation behavior is not a normative protocol requirement.
- Do not map a log message directly to a protocol verdict.
- Do not modify a running EPC, IMS or media-relay instance in this Skill.
- Version-sensitive commands must be discovered locally; no invented flags or
  hard-coded installation paths.
