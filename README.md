# ZeroX IAMScope v3.0

**Evidence-first AWS identity, attack-path, and remediation analysis for authorised cloud-security work.**

ZeroX IAMScope is a focused member of the ZeroX toolkit for cloud-security engineers, penetration testers, and defensive engineering teams. It is not intended to replace broad cloud posture platforms. Its purpose is to make a recurring workflow reproducible: collect a sanitized read-only snapshot, normalize identity and workload relationships, explain high-signal attack paths, prioritize the most consequential findings, generate reviewable remediation artifacts, and preserve machine-readable evidence for CI and reporting.

The project is designed to complement broad CSPM coverage from [Prowler][4], IAM graph and authorization analysis from [PMapper][2], and offensive cloud enumeration from [CloudFox][3]. AWS IAM Access Analyzer provides an important reference point for policy grammar and best-practice validation [5]. ZeroX IAMScope differentiates through a compact, local-first workflow that combines multi-hop reasoning, evidence bundles, baseline comparison, SARIF output, and remediation templates without executing changes.

## What is implemented

| Workflow | Capability |
|---|---|
| Read-only inventory | Versioned AWS snapshots for account context, IAM roles and users, attached and inline policy documents, trust policies, permissions boundaries, S3 exposure and encryption metadata, Lambda workload role links, and organization context when authorized. |
| IAM analysis | Detection of wildcard policy mutation, `iam:PassRole` chains for Lambda and EC2, identity-creation persistence, wildcard trust, external-account trust without visible conditions, and multi-hop role assumption into privileged roles. |
| Attack-path graph | Graph nodes and edges for principals, roles, permissions, resources, workloads, trust relationships, and runtime role bindings. |
| Risk prioritization | Explainable priority scores based on severity, confidence, exposure, exploitability, and blast radius. |
| Remediation | Finding-specific review-before-apply AWS CLI scripts and Terraform snippets, including prerequisites and warnings. Generated artifacts are never executed automatically. |
| CI and reporting | Terminal, JSON, Markdown, SARIF 2.1.0, severity-gated exit codes, and baseline comparison with new, resolved, and unchanged findings. |
| Safety | Offline analysis by default, explicit authorization gate for live collection, read-only API intent, no secret-value retrieval, and no automatic mutation. |

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

The primary command is `zerox-iamscope`.

## Daily workflow

Analyze an offline snapshot first. The fixture is sanitized and safe to use without AWS credentials.

```bash
zerox-iamscope version
zerox-iamscope analyze --snapshot tests/fixtures/sample_snapshot.json
zerox-iamscope analyze --snapshot tests/fixtures/advanced_snapshot.json --format markdown --output report.md
zerox-iamscope analyze --snapshot tests/fixtures/advanced_snapshot.json --format sarif --output findings.sarif
```

For CI, fail a build when new findings meet a chosen severity threshold. The baseline is a previous ZeroX IAMScope JSON report produced by the CLI.

```bash
zerox-iamscope analyze \
  --snapshot aws-snapshot.json \
  --baseline previous-findings.json \
  --only-new \
  --fail-on high \
  --format sarif \
  --output zerox-iamscope.sarif
```

The baseline comparison reports new, resolved, and unchanged findings. The stable finding key combines rule identifier, resource, and category, allowing teams to review drift without treating every scan as a new incident.

## Authorized AWS collection

The collector requires explicit scope confirmation and performs read-oriented operations only. It collects IAM and resource metadata needed for analysis, but does not retrieve secret values, mutate policies, change resource settings, or execute generated remediation.

```bash
zerox-iamscope collect \
  --profile authorized-assessment \
  --region us-east-1 \
  --output aws-snapshot.json \
  --confirm-scope

zerox-iamscope analyze --snapshot aws-snapshot.json
zerox-iamscope remediate --snapshot aws-snapshot.json --output-dir zerox-remediation
```

Use collection only against accounts for which you have written authorization. Review AWS API permissions, network scope, organizational impact, and data handling requirements before use.

## Remediation artifacts

```bash
zerox-iamscope remediate \
  --snapshot tests/fixtures/advanced_snapshot.json \
  --output-dir zerox-remediation
```

Each finding receives a directory containing a reviewable `remediate.sh` AWS CLI template, a Terraform block when a safe resource mapping is available, a README with prerequisites and warnings, and a top-level manifest. The generated scripts do not contain automatic execution logic beyond the commands shown for human review. They must be adapted to the organization’s naming, policy, approval, rollback, and change-management requirements.

## Rule catalog

| Rule | Meaning |
|---|---|
| `CP-IAM-001` | Wildcard AWS principal in a role trust policy. |
| `CP-IAM-XACCT-001` | External account trust without visible trust conditions. |
| `CP-IAM-PE-001` | `iam:PassRole` plus Lambda function creation capability. |
| `CP-IAM-PE-002` | `iam:PassRole` plus EC2 instance launch capability. |
| `CP-IAM-PE-003` | Broad IAM policy attachment or replacement capability. |
| `CP-IAM-PE-004` | Ability to create users and access keys, creating a persistence path. |
| `CP-IAM-PE-005` | Multi-hop role assumption reaching a role with a detected escalation path. |
| `CP-DATA-001` | Sensitive resource marked publicly exposed. |
| `CP-DATA-002` | Public resource marked as unencrypted. |

These are static, evidence-backed indicators rather than proof that exploitation will succeed. AWS authorization depends on identity policies, resource policies, permissions boundaries, session policies, SCPs, conditions, explicit denies, and service-specific behavior. Cross-account access requires the relevant permissions and trust on both sides and may still be blocked by an explicit deny [1]. IAM Access Analyzer policy validation is the appropriate complementary check for policy grammar and AWS best-practice findings [5].

## Testing

The repository contains safe offline fixtures for legacy simplified statements and full IAM policy documents. The test suite covers rule detections, nested policy parsing, multi-hop role paths, workload edges, remediation generation, baseline comparison, SARIF structure, serialized priority scores, unique finding identifiers, and safe-output checks.

```bash
pytest
ruff check .
```

The current release candidate passes **13 tests**, Ruff, offline JSON and SARIF generation, baseline and severity-gated CLI checks, remediation artifact generation, and a scan confirming that generated remediation does not retrieve secret values.

## Responsible use

ZeroX IAMScope is for authorised security research, internal assessment, and defensive engineering. Do not collect from accounts, resources, or identities without explicit permission. Do not place real credentials, secret values, or customer data in fixtures, issues, reports, or pull requests. See `SECURITY.md` for disclosure guidance.

## References

[1]: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html "AWS cross-account policy evaluation logic"

[2]: https://github.com/nccgroup/PMapper "NCC Group PMapper"

[3]: https://github.com/BishopFox/cloudfox "Bishop Fox CloudFox"

[4]: https://github.com/prowler-cloud/prowler "Prowler open-source cloud security platform"

[5]: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html "AWS IAM Access Analyzer policy validation"

## Explainability and local walkthroughs

Before using the project in an interview, assessment review, or public demonstration, read [`EXPERT_WALKTHROUGH.md`](EXPERT_WALKTHROUGH.md), [`LOCAL_TESTING_GUIDE.md`](LOCAL_TESTING_GUIDE.md), and [`RULE_CATALOG.md`](RULE_CATALOG.md). They explain the AWS concepts, rule decisions, evidence model, false-positive controls, safety boundaries, demo commands, and publication gates.
