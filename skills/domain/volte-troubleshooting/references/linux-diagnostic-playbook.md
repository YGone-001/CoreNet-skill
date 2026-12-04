# Linux Diagnostic Playbook

All commands are examples with placeholders. Verify local availability and
privilege before use. Category A is read-only; Category B is active or
privileged; Category C changes state and requires explicit authorization.

## Category A — read-only inspection

| Command | Purpose | Privilege | Output interpretation | Privacy |
| --- | --- | --- | --- | --- |
| `ip -br addr` | Interface and address inventory | none | Confirm address family and interface state | Addresses may be sensitive |
| `ip route` | IPv4 route selection | none | Check next hop and interface for the media/service path | Local topology |
| `ip -6 route` | IPv6 route selection | none | Check IPv6 reachability and relay path | Local topology |
| `ip rule` / `ip -6 rule` | Policy routing | none | Check non-default routing tables | Local topology |
| `ss -lntup` | Listening TCP/UDP sockets | none | Confirm local service ports and bind addresses | Process and port data |
| `ss -uanp` | UDP sockets | none | Confirm media/signaling sockets | Process data |
| `ps -eo pid,comm,args` | Process inventory | none | Identify local services and versions | Command lines may contain secrets |
| `systemctl status SERVICE --no-pager` | Service state | none | Check active/failed state and recent messages | Logs may be sensitive |
| `journalctl -u SERVICE --since TIME --no-pager` | Service logs | none/group | Correlate local events; do not treat log text as protocol truth | Logs may contain subscriber data |
| `tcpdump -D` | Capture interface list | root | Confirm the capture point | None |
| `tshark -v` | Decoder availability | none | Confirm local TShark availability | None |
| `tshark -G fields` | Field inventory | none | Confirm reviewed field names | None |
| `nft list ruleset` | Firewall rules | root | Check drop/reject rules on the media path | Rules may reveal topology |
| `iptables-save` / `ip6tables-save` | Legacy firewall rules | root | Check filtering and NAT rules | Rules may reveal topology |

## Category B — active or privileged investigation

- Starting a new packet capture (`tcpdump -i IFACE -w FILE`).
- Active reachability checks (`ping`, `traceroute`, `nc`).
- Privileged tracing (`strace`, `perf`).
- Large or sensitive log extraction.

These require authorization and a defined capture point and duration. They create
files or network traffic and may expose sensitive data.

## Category C — state-changing remediation

- Restarting a service.
- Modifying firewall or routes.
- Changing PCRF policy, subscriber data or bearer configuration.
- Media-relay control actions that modify sessions.

Never execute Category C without explicit authorization. Do not use destructive
commands as routine diagnostics.

## Expected observations

- Interface/route output explains reachability, not application success.
- Socket inventory explains local bindings, not far-end availability.
- Logs explain local implementation events, not standards behavior.
- Firewall rules explain filtering hypotheses, not observed packet loss.

## Interpretation cautions

- A listening socket is not a healthy procedure.
- A route is not a delivered packet.
- A log message is not a capture observation.
- Missing local logs do not prove the absence of an event.
