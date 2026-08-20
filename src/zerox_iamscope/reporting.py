"""Baseline comparison and SARIF reporting for CI and review workflows."""

from __future__ import annotations

from typing import Any

from .models import AnalysisResult, Finding, Severity


def finding_key(finding: Finding) -> str:
    return f"{finding.id}|{finding.resource}|{finding.category}"


def compare_results(current: AnalysisResult, baseline: AnalysisResult) -> dict[str, list[Finding]]:
    current_map = {finding_key(item): item for item in current.findings}
    baseline_map = {finding_key(item): item for item in baseline.findings}
    return {
        "new": [current_map[key] for key in sorted(current_map.keys() - baseline_map.keys())],
        "resolved": [baseline_map[key] for key in sorted(baseline_map.keys() - current_map.keys())],
        "unchanged": [current_map[key] for key in sorted(current_map.keys() & baseline_map.keys())],
    }


def _sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def to_sarif(result: AnalysisResult, findings: list[Finding] | None = None) -> dict[str, Any]:
    selected = findings if findings is not None else result.findings
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in selected:
        rules.setdefault(finding.id, {
            "id": finding.id,
            "name": finding.title,
            "shortDescription": {"text": finding.summary},
            "help": {"text": finding.remediation},
            "properties": {"category": finding.category, "tags": finding.tags},
        })
        results.append({
            "ruleId": finding.id,
            "level": _sarif_level(finding.severity),
            "message": {"text": f"{finding.title}: {finding.impact}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding.resource}}}],
            "properties": {
                "severity": finding.severity.value,
                "confidence": finding.confidence,
                "resource": finding.resource,
                "evidence": [item.model_dump() for item in finding.evidence],
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ZeroX IAMScope", "version": result.version, "rules": list(rules.values())}},
            "results": results,
            "properties": {"account_id": result.account_id, "region": result.region, "risk_score": result.risk_score},
        }],
    }
