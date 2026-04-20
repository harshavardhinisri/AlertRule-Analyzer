# Prometheus Rule Quality Linter

`promrule_lint.py` analyzes Prometheus alerting rule YAML files and flags quality issues that commonly cause:

- noisy paging from transient conditions
- weak incident context for on-call responders
- selectors with poor scope (too broad or too narrow)
- alert relationship problems (duplicates and weak escalation ladders)

## Why these checks

This tool favors high-signal checks over strict PromQL parsing depth. The goal is to catch reliability and operability anti-patterns early in code review and CI.

Implemented checks include:

- **Aggressive firing**
  - missing `for`
  - short `for` on threshold-based alerts
  - short `rate()/irate()/increase()` windows
- **Missing incident metadata**
  - missing `labels.severity`
  - missing `labels.team`
  - missing `annotations.summary`
  - missing `annotations.description`
  - missing `annotations.runbook_url`
- **Selector quality**
  - no explicit `{...}` selectors in expression
  - selectors lacking scoping labels (cluster/job/namespace/service/environment/team)
  - exact pinning of host-level labels (`instance`, `pod`, `node`, `container`)
- **Cross-alert relationships**
  - same alert name used with different expressions
  - multiple alerts with same expression + severity (possible duplicate notifications)
  - critical-tier alerts without warning-tier companion (informational recommendation)

## Requirements

- Python 3.9+
- `pyyaml`

Install dependency:

```bash
pip install pyyaml
```

## Usage

```bash
python promrule_lint.py alerts.yml
python promrule_lint.py rules/*.yaml --format text
python promrule_lint.py rules/*.yaml --format json
python promrule_lint.py rules/*.yaml --min-for-seconds 180
```

Exit codes:

- `0`: lint run completed (even if findings exist)
- `1`: input/parse errors encountered

## Example Output (text)

```text
Findings: 2 error(s), 4 warning(s), 1 info

1. [ERROR] MISSING_ANNOTATION - APIHigh5xx
   Location: sample_rules.yaml :: group=api
   Problem: Missing required annotation: description.
   Suggestion: Add `annotations.description` with concise incident context.
```

## Notes / trade-offs

- This tool uses lightweight parsing heuristics to stay fast and dependency-light.
- It intentionally avoids fully parsing PromQL ASTs, which may miss some edge cases.
- Findings are designed as guidance, not hard policy; tune thresholds and required metadata for your environment.
