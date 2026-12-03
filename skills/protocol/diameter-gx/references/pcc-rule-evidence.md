# PCC Rule evidence

Three evidence categories stay separate:

1. Rule instructions (`rule_instructions`).
2. Rule-level reports (`rule_reports`).
3. Capture-local rule history (`rule_inventory.rules`).

## Rule instructions

| Instruction kind | Meaning |
| --- | --- |
| `DYNAMIC_DEFINITION` | Charging-Rule-Definition inside Charging-Rule-Install |
| `RULE_NAME_REFERENCE` | Charging-Rule-Name reference (predefined activation or removal) |
| `RULE_BASE_NAME_REFERENCE` | Charging-Rule-Base-Name reference |
| `UNPROVEN_STRUCTURE` | grouped AVP not decoder-proven; no child inference |

Each instruction publishes its action (`INSTALL` / `REMOVE`), source frame,
observation and session references, AVP reference, structure status and whether
a Bearer-Identifier was present (presence only).

A dynamic definition carries reviewed Precedence, Service-Identifier,
Rating-Group, Flow-Status, QoS and Flow-Information evidence. A predefined rule
definition that is absent from the capture is never reconstructed.

## Rule identity

Rule names and base names are read internally only. A rule is identified by a
capture-scoped HMAC reference `rule-hmac-sha256:v1:<64 hex>` produced from the
local key, the capture SHA-256, a rule/rule-base domain separator and the rule
identity bytes. Without a local key the reference is `null` with status
`UNAVAILABLE`; no raw name and no unkeyed hash is published.

## Rule reports

Charging-Rule-Report publishes the referenced rule identity, PCC-Rule-Status,
Rule-Failure-Code, structure status and session/observation provenance. A report
with no usable rule reference is retained with `rule_ownership_status =
UNRESOLVED`. A report is never treated as independently verified enforcement.

## Rule history

Histories are built only for established rule identities and publish:

- install/remove instruction and definition counts and frames;
- report count, status history and failure codes;
- `definition_conflict` when the same rule identity has differing reviewed
  definitions;
- `report_without_observed_instruction` and
  `removal_without_observed_instruction`;
- `predefined_definition_not_observed`;
- `enforcement_status = RULE_ENFORCEMENT_NOT_PROVEN` and
  `resource_release_status = RESOURCE_RELEASE_NOT_PROVEN`.

## Explicit non-inferences

- An installation instruction is not installation success.
- A removal instruction is not confirmed resource release.
- A transaction-level 2xxx does not erase a rule-specific failure report; the
  observation is classified as
  `TRANSACTION_SUCCESS_WITH_RULE_FAILURE_REPORTED`.
- A rule report does not prove enforcement, bearer binding or user-plane
  delivery.
