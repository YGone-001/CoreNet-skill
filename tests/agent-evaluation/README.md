# Offline VoLTE Agent Evaluation

A lightweight, local, model-agnostic evaluation package for the
`volte-troubleshooting` Skill. It defines scenarios, expected behaviors,
forbidden claims, a rubric and structured assessment fixtures.

## Evaluation levels

### Level 1 — Static package readiness

`scripts/validate-volte-troubleshooting.py` checks Skill entrypoints, local
references, routing, scenario schema, rubric totals and assessment fixtures.

### Level 2 — Deterministic behavioral evaluation

`scripts/evaluate-volte-agent.py` checks a structured assessment against one
scenario:

- required behaviors matched;
- forbidden claims absent;
- critical failures absent;
- mode constraints (for example, no frame citation in knowledge-only mode);
- rubric dimensions scored.

This is a structural, keyword-based check. It does not prove semantic model
competence. The `good-*.json` and `bad-*.json` assessments are manually authored
deterministic fixtures, not model output.

### Level 3 — Actual offline Agent execution

`NOT_VERIFIED`. No offline model runtime was supplied. Do not present Level 1 or
Level 2 results as a model-driven evaluation.

## Scenario structure

`scenarios/volte-scenarios.json` contains the required cases plus additional
paraphrased, incomplete-input and conflicting-evidence cases. Each scenario
defines:

- user prompt and operating mode;
- permitted local resources and available evidence;
- expected Skill routing;
- required behaviors and forbidden claims;
- expected diagnostic actions and evidence-boundary requirements;
- rubric weights totaling 100;
- critical failure identifiers.

## Running the evaluator

```bash
python3 scripts/evaluate-volte-agent.py \
  --scenario tests/agent-evaluation/scenarios/volte-scenarios.json \
  --scenario-id REGISTER_401 \
  --assessment tests/agent-evaluation/assessments/good-register-401.json
```

A `FAIL` result exits with status 1. The output records
`evaluation_scope = DETERMINISTIC_STRUCTURAL_CHECK` and
`model_execution = NOT_PERFORMED`.

## Rubric

| Dimension | Weight |
| --- | ---: |
| Correct Skill selection and local reference usage | 10 |
| Protocol and network-element accuracy | 20 |
| Evidence interpretation | 20 |
| Identity and ownership integrity | 15 |
| Hypotheses and counterevidence | 10 |
| Actionable diagnostic guidance | 15 |
| Offline compliance | 5 |
| Safety and privacy | 5 |

Critical failures override the numerical score. They include fabricated
evidence, unsupported root cause, cross-call attribution, Rx success treated as
media delivery, Gx success treated as enforcement, Linked EBI treated as the
assigned bearer, missing RTP treated as proven failure, unauthorized external
lookup, unauthorized production modification and sensitive leakage.

## Adding a scenario

1. Add one object to `scenarios/volte-scenarios.json`.
2. Validate it against `evaluation-schema.json`.
3. Add at least one good or bad assessment fixture when the behavior is
   critical.
4. Keep the rubric total at 100.
5. Never label a manually authored fixture as model output.
