#!/usr/bin/env python3
"""
Prometheus alerting rule quality analyzer.

Usage:
  python promrule_lint.py rules/*.yml
  python promrule_lint.py rules.yml --format json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    print("Missing dependency: pyyaml. Install with: pip install pyyaml", file=sys.stderr)
    sys.exit(2)


SEVERITY_ORDER = {"critical": 3, "warning": 2, "info": 1}
SELECTOR_LABELS_HINT = {"job", "namespace", "service", "cluster", "environment", "team"}
EXACT_TARGET_LABELS = {"instance", "pod", "node", "container"}


@dataclass
class Alert:
    file: str
    group: str
    name: str
    expr: str
    duration: str | None
    labels: dict[str, str]
    annotations: dict[str, str]


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    file: str
    group: str
    alert: str
    suggestion: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze Prometheus alerting rules for quality issues and anti-patterns."
    )
    parser.add_argument("files", nargs="+", help="One or more Prometheus rule YAML files.")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format. Default: text",
    )
    parser.add_argument(
        "--min-for-seconds",
        type=int,
        default=120,
        help="Minimum recommended alert 'for' duration in seconds. Default: 120",
    )
    return parser.parse_args()


def parse_duration_seconds(value: str | None) -> int | None:
    if not value:
        return None
    # Prometheus durations can be "5m", "1h30m", etc.
    pattern = re.compile(r"(\d+)([smhdwy])")
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
    pos = 0
    total = 0
    for match in pattern.finditer(value):
        if match.start() != pos:
            return None
        num = int(match.group(1))
        unit = match.group(2)
        total += num * units[unit]
        pos = match.end()
    if pos != len(value):
        return None
    return total


def load_alerts(paths: list[str]) -> tuple[list[Alert], list[str]]:
    alerts: list[Alert] = []
    errors: list[str] = []

    for file_path in paths:
        path = Path(file_path)
        if not path.exists():
            errors.append(f"{file_path}: file does not exist")
            continue
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except Exception as exc:
            errors.append(f"{file_path}: YAML parse failed ({exc})")
            continue

        for doc in docs:
            if not isinstance(doc, dict):
                continue
            groups = doc.get("groups")
            if not isinstance(groups, list):
                continue

            for group in groups:
                if not isinstance(group, dict):
                    continue
                group_name = str(group.get("name", "unknown-group"))
                rules = group.get("rules", [])
                if not isinstance(rules, list):
                    continue

                for rule in rules:
                    if not isinstance(rule, dict):
                        continue
                    name = rule.get("alert")
                    expr = rule.get("expr")
                    if not name or not expr:
                        continue
                    labels_raw = rule.get("labels", {}) or {}
                    annotations_raw = rule.get("annotations", {}) or {}
                    labels = {str(k): str(v) for k, v in labels_raw.items() if isinstance(labels_raw, dict)}
                    annotations = {
                        str(k): str(v) for k, v in annotations_raw.items() if isinstance(annotations_raw, dict)
                    }
                    alerts.append(
                        Alert(
                            file=file_path,
                            group=group_name,
                            name=str(name),
                            expr=str(expr),
                            duration=str(rule.get("for")) if rule.get("for") is not None else None,
                            labels=labels,
                            annotations=annotations,
                        )
                    )
    return alerts, errors


def extract_selectors(expr: str) -> list[tuple[str, str]]:
    # Very lightweight parse: captures metric{...} selectors.
    # This intentionally prefers practical signal over strict PromQL parsing.
    pattern = re.compile(r"([a-zA-Z_:][a-zA-Z0-9_:]*)\{([^}]*)\}")
    return [(m.group(1), m.group(2).strip()) for m in pattern.finditer(expr)]


def parse_label_matchers(selector: str) -> dict[str, str]:
    matchers: dict[str, str] = {}
    for part in selector.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|=|!=)\s*".*"', part)
        if m:
            matchers[m.group(1)] = m.group(2)
    return matchers


def looks_like_threshold_expr(expr: str) -> bool:
    return any(op in expr for op in (">", "<", ">=", "<="))


def rate_windows_too_small(expr: str) -> bool:
    for m in re.finditer(r"(?:rate|irate|increase)\([^\[]+\[([^\]]+)\]\)", expr):
        win = parse_duration_seconds(m.group(1))
        if win is not None and win < 120:
            return True
    return False


def lint_alerts(alerts: list[Alert], min_for_seconds: int) -> list[Finding]:
    findings: list[Finding] = []
    by_name: dict[str, list[Alert]] = {}
    by_expr_sev: dict[tuple[str, str], list[Alert]] = {}

    for alert in alerts:
        by_name.setdefault(alert.name, []).append(alert)
        sev = alert.labels.get("severity", "").lower()
        by_expr_sev.setdefault((alert.expr.strip(), sev), []).append(alert)

        # 1) Firing aggressiveness and transient conditions
        dur_seconds = parse_duration_seconds(alert.duration)
        if alert.duration is None:
            findings.append(
                Finding(
                    severity="warning",
                    code="MISSING_FOR",
                    message="Alert has no 'for' duration and may fire on transient spikes.",
                    file=alert.file,
                    group=alert.group,
                    alert=alert.name,
                    suggestion=f"Set a stabilizing duration, e.g. `for: {max(2, min_for_seconds // 60)}m`.",
                )
            )
        elif dur_seconds is None:
            findings.append(
                Finding(
                    severity="warning",
                    code="INVALID_FOR",
                    message=f"Alert has an unparseable 'for' duration: {alert.duration!r}.",
                    file=alert.file,
                    group=alert.group,
                    alert=alert.name,
                    suggestion="Use Prometheus duration format like `30s`, `5m`, or `1h`.",
                )
            )
        elif dur_seconds < min_for_seconds and looks_like_threshold_expr(alert.expr):
            findings.append(
                Finding(
                    severity="warning",
                    code="SHORT_FOR",
                    message=f"Alert 'for' duration ({alert.duration}) is short for a threshold-based alert.",
                    file=alert.file,
                    group=alert.group,
                    alert=alert.name,
                    suggestion=f"Increase 'for' to at least {min_for_seconds}s unless immediate paging is intended.",
                )
            )

        if rate_windows_too_small(alert.expr):
            findings.append(
                Finding(
                    severity="warning",
                    code="SHORT_RATE_WINDOW",
                    message="Expression uses a very short rate window (<2m), prone to noise.",
                    file=alert.file,
                    group=alert.group,
                    alert=alert.name,
                    suggestion="Use a longer range vector (for example `[5m]`) for steadier signals.",
                )
            )

        # 2) Missing incident context metadata
        required_annotations = {"summary", "description"}
        for key in sorted(required_annotations):
            if key not in alert.annotations or not alert.annotations[key].strip():
                findings.append(
                    Finding(
                        severity="error",
                        code="MISSING_ANNOTATION",
                        message=f"Missing required annotation: {key}.",
                        file=alert.file,
                        group=alert.group,
                        alert=alert.name,
                        suggestion=f"Add `annotations.{key}` with concise incident context.",
                    )
                )

        if "runbook_url" not in alert.annotations:
            findings.append(
                Finding(
                    severity="warning",
                    code="MISSING_RUNBOOK",
                    message="Missing runbook reference (`annotations.runbook_url`).",
                    file=alert.file,
                    group=alert.group,
                    alert=alert.name,
                    suggestion="Link to a runbook to speed up triage and mitigation.",
                )
            )

        for label in ("severity", "team"):
            if label not in alert.labels or not alert.labels[label].strip():
                findings.append(
                    Finding(
                        severity="error",
                        code="MISSING_LABEL",
                        message=f"Missing required label: {label}.",
                        file=alert.file,
                        group=alert.group,
                        alert=alert.name,
                        suggestion=f"Set `labels.{label}` to support routing and ownership.",
                    )
                )

        # 3) Too broad / too narrow selectors
        selectors = extract_selectors(alert.expr)
        if not selectors:
            findings.append(
                Finding(
                    severity="info",
                    code="NO_LABEL_SELECTOR",
                    message="Expression has no explicit metric selectors; scope may be overly broad.",
                    file=alert.file,
                    group=alert.group,
                    alert=alert.name,
                    suggestion="Where applicable, constrain metrics with labels like cluster/job/namespace.",
                )
            )
        else:
            for metric, selector in selectors:
                matchers = parse_label_matchers(selector)
                if matchers and not (SELECTOR_LABELS_HINT & set(matchers)):
                    findings.append(
                        Finding(
                            severity="warning",
                            code="WEAK_SELECTOR_SCOPE",
                            message=f"Selector on `{metric}` lacks common scoping labels.",
                            file=alert.file,
                            group=alert.group,
                            alert=alert.name,
                            suggestion=(
                                "Consider including context labels such as "
                                "cluster/namespace/service/job when available."
                            ),
                        )
                    )
                for lbl, op in matchers.items():
                    if lbl in EXACT_TARGET_LABELS and op == "=":
                        findings.append(
                            Finding(
                                severity="warning",
                                code="OVERLY_NARROW_SELECTOR",
                                message=f"Selector pins `{lbl}` to an exact value, reducing coverage.",
                                file=alert.file,
                                group=alert.group,
                                alert=alert.name,
                                suggestion="Prefer higher-level dimensions unless this alert is intentionally host-specific.",
                            )
                        )

    # 4) Relationships between alerts
    for name, grouped in by_name.items():
        if len(grouped) > 1:
            distinct_exprs = {a.expr.strip() for a in grouped}
            if len(distinct_exprs) > 1:
                sample = grouped[0]
                findings.append(
                    Finding(
                        severity="error",
                        code="DUPLICATE_ALERT_NAME",
                        message=f"Alert name `{name}` is reused with different expressions.",
                        file=sample.file,
                        group=sample.group,
                        alert=sample.name,
                        suggestion="Use unique alert names to avoid confusion and routing mistakes.",
                    )
                )

    # duplicate expression + severity can create duplicate pages
    for (_expr, sev), grouped in by_expr_sev.items():
        if sev and len(grouped) > 1:
            names = sorted({a.name for a in grouped})
            for a in grouped:
                findings.append(
                    Finding(
                        severity="warning",
                        code="POTENTIAL_DUPLICATE_SIGNAL",
                        message=f"Multiple alerts share same expression and severity ({', '.join(names)}).",
                        file=a.file,
                        group=a.group,
                        alert=a.name,
                        suggestion="Consider consolidating or differentiating thresholds to reduce duplicate notifications.",
                    )
                )

    # Check warning/critical ladder consistency for similarly named alerts
    normalized: dict[str, set[str]] = {}
    for a in alerts:
        sev = a.labels.get("severity", "").lower()
        if sev not in SEVERITY_ORDER:
            continue
        base = re.sub(r"(critical|warning|info)", "", a.name, flags=re.IGNORECASE)
        base = re.sub(r"[_\-\s]+", "", base).lower()
        normalized.setdefault(base, set()).add(sev)

    for base, sevs in normalized.items():
        if "critical" in sevs and "warning" not in sevs:
            candidate = next(
                (
                    a
                    for a in alerts
                    if re.sub(r"[_\-\s]+", "", re.sub(r"(critical|warning|info)", "", a.name, flags=re.I)).lower() == base
                    and a.labels.get("severity", "").lower() == "critical"
                ),
                None,
            )
            if candidate:
                findings.append(
                    Finding(
                        severity="info",
                        code="MISSING_WARNING_TIER",
                        message="Critical alert exists without a warning-tier companion.",
                        file=candidate.file,
                        group=candidate.group,
                        alert=candidate.name,
                        suggestion="Consider adding a warning alert for earlier detection and lower-noise escalation.",
                    )
                )

    priority = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (priority.get(f.severity, 9), f.file, f.group, f.alert, f.code))
    return findings


def render_text(findings: list[Finding], errors: list[str]) -> str:
    lines: list[str] = []
    if errors:
        lines.append("Input errors:")
        for err in errors:
            lines.append(f"  - {err}")
        lines.append("")

    if not findings:
        lines.append("No issues found. Rules look healthy.")
        return "\n".join(lines)

    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append(
        "Findings: "
        f"{counts.get('error', 0)} error(s), "
        f"{counts.get('warning', 0)} warning(s), "
        f"{counts.get('info', 0)} info"
    )
    lines.append("")

    for idx, f in enumerate(findings, start=1):
        lines.append(f"{idx}. [{f.severity.upper()}] {f.code} - {f.alert}")
        lines.append(f"   Location: {f.file} :: group={f.group}")
        lines.append(f"   Problem: {f.message}")
        lines.append(f"   Suggestion: {f.suggestion}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    args = parse_args()
    alerts, errors = load_alerts(args.files)
    findings = lint_alerts(alerts, min_for_seconds=args.min_for_seconds)

    if args.format == "json":
        payload = {
            "input_errors": errors,
            "findings": [f.__dict__ for f in findings],
            "summary": {
                "error": sum(1 for f in findings if f.severity == "error"),
                "warning": sum(1 for f in findings if f.severity == "warning"),
                "info": sum(1 for f in findings if f.severity == "info"),
            },
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render_text(findings, errors), end="")

    # non-zero exit only on parser/input errors, not lint findings
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
