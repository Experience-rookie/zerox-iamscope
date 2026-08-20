"""Command-line interface for ZeroX IAMScope."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from .analyzer import analyze_snapshot
from .collector import collect_aws_snapshot
from .models import AnalysisResult, Severity
from .reporting import compare_results, to_sarif

BANNER = r'''\n███████╗███████╗██████╗  ██████╗ ██╗  ██╗███╗   ███╗███████╗████████╗ █████╗
╚══███╔╝██╔════╝██╔══██╗██╔═══██╗╚██╗██╔╝████╗ ████║██╔════╝╚══██╔══╝██╔══██╗
  ███╔╝ █████╗  ██████╔╝██║   ██║ ╚███╔╝ ██╔████╔██║█████╗     ██║   ███████║
 ███╔╝  ██╔══╝  ██╔══██╗██║   ██║ ██╔██╗ ██║╚██╔╝██║██╔══╝     ██║   ██╔══██╗
███████╗███████╗██║  ██║╚██████╔╝██╔╝ ██╗██║ ╚═╝ ██║███████╗   ██║   ██║  ██║
╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝

ZeroX IAMScope v3.0 — Advanced AWS IAM Condition-Based Metadata Enumerator
Part of the ZeroX toolkit | For authorised security research only.
'''

app = typer.Typer(help="ZeroX IAMScope v3.0: evidence-first cloud identity, trust, and remediation analysis.")
console = Console()


def _load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise typer.BadParameter(f"Snapshot not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise typer.BadParameter(f"Invalid JSON snapshot: {exc}") from exc


def _render_markdown(result: AnalysisResult) -> str:
    lines = [
        "# ZeroX IAMScope v3.0 Analysis",
        "",
        f"- Account: `{result.account_id or 'unknown'}`",
        f"- Region: `{result.region or 'unknown'}`",
        f"- Risk score: `{result.risk_score}`",
        f"- Findings: `{len(result.findings)}`",
        "",
        "## Findings",
        "",
    ]
    for finding in result.findings:
        lines.extend([
            f"### {finding.id}: {finding.title}",
            "",
            f"**Severity:** `{finding.severity.value}`  ",
            f"**Resource:** `{finding.resource}`  ",
            f"**Confidence:** `{finding.confidence:.0%}`  ",
            f"**Priority score:** `{finding.priority_score}`",
            "",
            finding.summary,
            "",
            f"**Impact:** {finding.impact}",
            "",
            f"**Remediation:** {finding.remediation}",
            "",
            "#### Evidence",
            "",
        ])
        for evidence in finding.evidence:
            lines.append(f"- `{evidence.source}`: {evidence.statement}")
        lines.append("")
    return "\n".join(lines)


def _has_threshold(findings: list, threshold: Severity) -> bool:
    rank = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
    return any(rank[item.severity] >= rank[threshold] for item in findings)


def _render_terminal(result: AnalysisResult, min_severity: Severity) -> None:
    rank = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
    selected = [item for item in result.findings if rank[item.severity] >= rank[min_severity]]
    console.print(f"[bold]ZeroX IAMScope v3.0[/bold]  account={result.account_id or 'unknown'} region={result.region or 'unknown'}")
    console.print(f"Risk score: [bold]{result.risk_score}[/bold] | Findings: {len(selected)}")
    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Resource")
    table.add_column("Priority")
    table.add_column("Title")
    for finding in selected:
        colour = {
            Severity.CRITICAL: "red",
            Severity.HIGH: "bright_red",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "green",
            Severity.INFO: "white",
        }[finding.severity]
        table.add_row(finding.id, f"[{colour}]{finding.severity.value}[/{colour}]", finding.category, finding.resource, str(finding.priority_score), finding.title)
    console.print(table)
    if selected:
        console.print("\n[bold]Next action:[/bold] Run with --format markdown or --format json to preserve evidence for reporting and CI.")


@app.command()
def analyze(
    snapshot: Annotated[Path, typer.Option("--snapshot", "-s", exists=False, help="Offline JSON snapshot to analyze.")],
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write rendered output to a file.")] = None,
    format: Annotated[str, typer.Option("--format", help="Output format: terminal, json, markdown, or sarif.")] = "terminal",
    min_severity: Annotated[Severity, typer.Option("--min-severity", help="Hide findings below this severity in terminal output.")] = Severity.INFO,
    profile: Annotated[str | None, typer.Option("--profile", help="Credential profile label; offline analysis never contacts AWS.")] = None,
    baseline: Annotated[Path | None, typer.Option("--baseline", help="Previous ZeroX IAMScope JSON result for differential analysis.")] = None,
    only_new: Annotated[bool, typer.Option("--only-new", help="Report only findings absent from the baseline.")] = False,
    fail_on: Annotated[Severity | None, typer.Option("--fail-on", help="Exit with code 1 when findings meet or exceed this severity.")] = None,
) -> None:
    """Analyze a sanitized offline snapshot without making network calls."""
    result = analyze_snapshot(_load_json(snapshot), profile=profile)
    selected_findings = result.findings
    diff_summary = None
    if baseline:
        baseline_result = AnalysisResult.model_validate(_load_json(baseline))
        diff_summary = compare_results(result, baseline_result)
        selected_findings = diff_summary["new"] if only_new else result.findings
        result.metadata["baseline"] = {"new": len(diff_summary["new"]), "resolved": len(diff_summary["resolved"]), "unchanged": len(diff_summary["unchanged"])}
    if format == "json":
        payload = result.model_copy(update={"findings": selected_findings}).model_dump()
        payload["risk_score"] = round(sum(item.priority_score for item in selected_findings), 2)
        rendered = json.dumps(payload, indent=2, default=str)
    elif format == "sarif":
        rendered = json.dumps(to_sarif(result, selected_findings), indent=2)
    elif format == "markdown":
        rendered = _render_markdown(result.model_copy(update={"findings": selected_findings}))
    elif format == "terminal":
        _render_terminal(result.model_copy(update={"findings": selected_findings}), min_severity)
        if diff_summary:
            console.print(f"Baseline: [green]{len(diff_summary['new'])} new[/green], {len(diff_summary['resolved'])} resolved, {len(diff_summary['unchanged'])} unchanged")
        if fail_on and _has_threshold(selected_findings, fail_on):
            raise typer.Exit(code=1)
        return
    else:
        raise typer.BadParameter("format must be terminal, json, markdown, or sarif")
    if output:
        output.write_text(rendered + "\n", encoding="utf-8")
        console.print(f"Wrote {format} output to {output}")
    else:
        typer.echo(rendered)
    if fail_on and _has_threshold(selected_findings, fail_on):
        raise typer.Exit(code=1)


@app.command()
def remediate(
    snapshot: Annotated[Path, typer.Option("--snapshot", "-s", exists=False, help="Offline JSON snapshot to analyze.")],
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o", help="Directory for generated remediation artifacts.")] = Path("zerox-remediation"),
) -> None:
    """Generate review-before-apply AWS CLI and Terraform remediation artifacts."""
    result = analyze_snapshot(_load_json(snapshot))
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest = {"tool": result.tool, "version": result.version, "findings": []}
    for finding in result.findings:
        plan = finding.remediation_plan
        if plan is None:
            continue
        finding_dir = output_dir / finding.id
        finding_dir.mkdir(parents=True, exist_ok=True)
        aws_cli_path = finding_dir / "remediate.sh"
        aws_cli_path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n\n# REVIEW BEFORE APPLY — generated by ZeroX IAMScope; not executed automatically.\n" + "\n".join(plan.aws_cli) + "\n", encoding="utf-8")
        aws_cli_path.chmod(0o750)
        if plan.terraform:
            (finding_dir / "remediation.tf").write_text("# REVIEW BEFORE APPLY — generated by ZeroX IAMScope.\n" + plan.terraform + "\n", encoding="utf-8")
        (finding_dir / "README.md").write_text("# " + finding.id + " remediation\n\n" + "\n".join(f"- {item}" for item in plan.prerequisites + plan.warnings) + "\n", encoding="utf-8")
        manifest["findings"].append({"id": finding.id, "resource": finding.resource, "aws_cli": str(aws_cli_path), "terraform": str(finding_dir / "remediation.tf") if plan.terraform else None})
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    console.print(f"Generated remediation artifacts for {len(manifest['findings'])} findings in {output_dir}")


@app.command()
def collect(
    output: Annotated[Path, typer.Option("--output", "-o", help="Path for the generated JSON snapshot.")],
    profile: Annotated[str | None, typer.Option("--profile", help="AWS credential profile to use.")] = None,
    region: Annotated[str | None, typer.Option("--region", help="AWS region for the read-only collection.")] = None,
    confirm_scope: Annotated[bool, typer.Option("--confirm-scope", help="Confirm you are authorized to assess this account.")] = False,
) -> None:
    """Collect a versioned, read-only AWS snapshot; never retrieves secret values."""
    if not confirm_scope:
        raise typer.BadParameter("Pass --confirm-scope only after confirming written authorization and assessment scope.")
    try:
        snapshot = collect_aws_snapshot(profile=profile, region=region)
    except Exception as exc:
        raise typer.Exit(code=3) from exc
    output.write_text(json.dumps(snapshot, indent=2, default=str) + "\\n", encoding="utf-8")
    console.print(f"Wrote read-only AWS snapshot to {output}")


@app.command()
def version() -> None:
    """Print the ZeroX IAMScope version and banner."""
    typer.echo(BANNER)


if __name__ == "__main__":
    app()
