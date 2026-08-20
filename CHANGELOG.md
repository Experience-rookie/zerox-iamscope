# Changelog

## [3.0.0] - 2026-08-16

ZeroX IAMScope v3.0 promotes the project from a narrow prototype into a practical, local-first AWS identity and attack-path workflow for authorized cloud-security assessments.

### Added

The release introduces a versioned AWS snapshot schema and a broader read-only collector for IAM roles, users, attached and inline policy documents, trust metadata, permissions boundaries, organization context, S3 exposure and encryption metadata, and Lambda workload role links. The collector continues to avoid secret-value retrieval and mutation APIs.

The rules engine now understands both simplified fixtures and full IAM policy documents. It detects wildcard policy mutation, `iam:PassRole` chains for Lambda and EC2, identity-creation persistence, wildcard trust, external-account trust without visible conditions, multi-hop role assumption into privileged roles, sensitive public exposure, and public unencrypted resources.

Findings now include explainable priority factors for confidence, exposure, exploitability, and blast radius. The CLI supports SARIF 2.1.0, baseline comparison, new/resolved/unchanged analysis, severity-gated exit codes, and advanced offline fixtures.

Every supported finding receives an AWS CLI remediation template and Terraform guidance, accompanied by prerequisites and review warnings. Generated remediation is never executed automatically.

### Validation

The release candidate passed **13 tests**, Ruff linting, legacy and full-document fixture analysis, SARIF generation, baseline comparison, severity-gated failure behavior, remediation artifact generation, secret-output safety checks, and `git diff --check`. GitHub Actions now repeats the core tests, analysis, reporting, remediation, and safety checks on Python 3.11 and 3.12.

### Hardening and explainability

The v3.0 hardening cycle adds explicit-deny-aware effective action filtering, contextual severity reduction for constrained PassRole, collector completeness manifests, partial-snapshot warnings, SHA-256 snapshot integrity metadata, a collector integration test, expert walkthrough documentation, a local testing guide, and a versioned rule-governance catalog.

The final local gate passes **13 tests**, Ruff, Python compilation, positive and negative validation matrices, false-positive probes, JSON and SARIF output, remediation generation, authorization gating, malformed-input handling, and generated-artifact safety checks.

### Safety

ZeroX IAMScope is for authorized security research and defensive engineering. Live collection requires explicit scope confirmation and remains read-only. Review all generated commands and Terraform before applying them. Do not place credentials, secret values, or customer data in fixtures or reports.
