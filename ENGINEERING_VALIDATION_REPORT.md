# ZeroX IAMScope v3.0.0 Engineering Validation Report

## Executive conclusion

ZeroX IAMScope is **functionally reliable for its current intended scope**, but it is not yet possible to claim that it is universally “the very best” cloud-security tool. The validated product is a focused AWS identity and attack-path analyzer, not a complete CSPM, authorization simulator, or cloud penetration-testing platform.

For the implemented workflow—**offline or authorized read-only snapshot → IAM and exposure analysis → explainable finding → baseline/CI output → reviewable remediation artifacts**—the release currently behaves as intended across the tested scenarios. The final regression suite passes **13 tests**, the dedicated validation matrix passes all positive and negative controls, malformed input and missing authorization fail safely, SARIF and remediation workflows function, and generated artifacts contain no secret-retrieval commands.

The most important false-positive improvement made during this validation was for tightly constrained `iam:PassRole` plus Lambda permissions. Broad, unconstrained chains remain high-severity findings. When `iam:PassRole` is restricted to a non-wildcard role resource and has a condition such as `iam:PassedToService`, ZeroX IAMScope now reports a **medium-confidence advisory** rather than a high-severity alert. This is a better daily-engineering behavior because the relationship still deserves review, but it is not equivalent to unrestricted privilege escalation.

## Why this tool exists

Security engineers and authorized penetration testers repeatedly need to answer five operational questions:

| Question | ZeroX IAMScope response |
|---|---|
| What identities and workloads exist? | Builds a sanitized, versioned snapshot of IAM principals, policies, trust relationships, resources, Lambda role bindings, and account context. |
| Can an identity reach more privilege than expected? | Detects policy mutation, PassRole-to-compute chains, identity-creation persistence, and multi-hop role paths. |
| Is cross-account access explainable and constrained? | Detects wildcard trust and external-account trust without visible conditions and records graph edges. |
| Which issue should be fixed first? | Computes an explainable priority score from severity, confidence, exposure, exploitability, and blast radius. |
| Can the result enter an engineering workflow? | Produces JSON, Markdown, SARIF, baseline diffs, CI exit behavior, AWS CLI templates, and Terraform guidance. |

The product is deliberately focused. Broad posture and compliance coverage belong to tools such as Prowler, while IAM graph and authorization analysis are established areas for PMapper. ZeroX IAMScope’s intended value is the connective workflow: **evidence-backed identity paths with practical, reviewable remediation**.

## Test methodology

The validation used four classes of scenarios. Positive scenarios contain a specific security relationship that the corresponding rule is designed to detect. Negative controls contain a nearby but materially safer configuration and assert that the high-risk rule does not appear. Boundary tests exercise empty snapshots, full IAM policy-document structures, conditional trusts, service principals, and constrained permission resources. Integration tests exercise the actual CLI rather than only importing internal Python functions.

The test process was intentionally offline for analysis. The live AWS collector was tested at the command boundary for its authorization gate, but no real AWS account was scanned and no cloud mutation was attempted. This avoids confusing unit correctness with an uncontrolled live-cloud experiment.

## Function-by-function results

| Function | Scenario | Why the scenario exists | Expected behavior | Observed result | Status |
|---|---|---|---|---|---|
| Broad IAM policy mutation | `iam:AttachRolePolicy` with `Resource: "*"` | Finds identities that can attach or replace policies broadly, a direct route to privilege expansion. | Emit `CP-IAM-PE-003` as critical. | Exactly one finding; risk score 8.18; unique ID; remediation plan attached. | Passed |
| PassRole to Lambda | `iam:PassRole` plus `lambda:CreateFunction` with broad scope | Models a common workload-based escalation path in which a principal passes a more privileged role to compute. | Emit `CP-IAM-PE-001` as high for broad scope. | Exactly one high finding; risk score 6.02; AWS CLI and Terraform guidance generated. | Passed |
| PassRole to EC2 | `iam:PassRole` plus `ec2:RunInstances` with broad scope | Models instance-profile escalation through newly launched compute. | Emit `CP-IAM-PE-002` as high for broad scope. | Exactly one high finding; risk score 6.00; remediation generated. | Passed |
| Identity creation persistence | `iam:CreateUser` plus `iam:CreateAccessKey` | Detects a durable credential-creation path that can survive workload changes. | Emit `CP-IAM-PE-004`. | Exactly one high finding; remediation guidance attached. | Passed |
| Wildcard trust | Role trust with AWS principal `"*"` | Detects roles that may be assumable by unintended AWS principals. | Emit `CP-IAM-001`. | Exactly one high finding and trust-policy remediation. | Passed |
| External account trust | Trust to account `999999999999` without conditions | Finds cross-account relationships that lack visible constraint context. | Emit `CP-IAM-XACCT-001` and a `can-assume` graph edge. | Exactly one finding and graph edge. | Passed |
| Multi-hop trust path | Builder role can assume a role with an EC2 PassRole chain | Finds paths that are not obvious when identities are reviewed in isolation. | Emit `CP-IAM-PE-005`. | Finding emitted; workload and trust edges preserved. | Passed |
| Sensitive public exposure | S3 resource marked public and sensitive | Detects direct confidentiality exposure. | Emit `CP-DATA-001` as critical. | Exactly one critical finding and public-access remediation. | Passed |
| Public unencrypted resource | Public S3 resource with `encrypted: false` | Detects a defense-in-depth and policy-compliance gap. | Emit `CP-DATA-002`. | Exactly one high finding and encryption remediation. | Passed |
| Conditioned external trust | External trust with an `ExternalId` condition | Prevents a blanket cross-account alert when a visible control is present. | Do not emit the unconditioned-trust rule. | Zero findings. | Passed |
| Scoped least privilege | `s3:GetObject` on an approved ARN prefix | Prevents escalation rules from treating ordinary scoped access as dangerous. | Do not emit privilege-escalation rules. | Zero findings. | Passed |
| Explicit deny only | Policy contains only `Effect: Deny` for dangerous actions | Prevents a deny statement from being mistaken for an effective permission. | Do not emit escalation findings. | Zero findings. | Passed |
| Allow plus explicit deny | Dangerous allow is directly blocked by a matching deny. | Prevents effective-permission false positives when an allow and deny coexist. | Do not emit PassRole escalation findings. | Zero escalation findings. | Passed |
| Service principal trust | Lambda service principal assumes an execution role | Prevents AWS service trust from being misclassified as an external-account trust. | Do not emit cross-account trust finding. | Zero findings. | Passed |
| Constrained PassRole | PassRole restricted to an approved role ARN with `iam:PassedToService` | Reduces false-positive severity for constrained chains that still deserve review. | Emit an advisory medium finding with lower confidence, not a high alert. | `CP-IAM-PE-001`, medium severity, confidence 0.62, priority 3.65. | Passed |
| Empty snapshot | No principals, resources, or workloads | Confirms that a valid empty assessment does not invent risk. | Zero findings and zero risk. | Zero findings and risk score 0. | Passed |
| Determinism | Analyze the same fixture twice | Daily engineering workflows require reproducible output for diffs and CI. | Byte-equivalent serialized results. | Deterministic output. | Passed |
| Unique identifiers | Analyze fixtures with multiple findings | Prevents remediation directories or downstream records from overwriting one another. | Every finding ID unique per result. | Unique IDs confirmed. | Passed |

## CLI and integration validation

| Workflow | Test | Result |
|---|---|---|
| JSON report | Analyze advanced snapshot with `--format json` | Passed; serialized risk and priority fields present. |
| Markdown report | Existing command path and renderer | Passed in regression coverage. |
| SARIF | Generate SARIF 2.1.0 for CI | Passed; 3 results and tool metadata present. |
| Baseline diff | Remove one baseline finding and compare | Passed; 1 new finding, 0 resolved findings, unchanged set preserved. |
| Severity gate | Run with `--fail-on high` | Passed; exits with code 1 when high findings exist. |
| Remediation | Generate artifacts for advanced fixture | Passed; 3 AWS CLI scripts and 3 Terraform snippets. |
| Artifact safety | Search generated files for secret retrieval commands | Passed; no `get-secret-value` or `get-parameter` commands present. |
| Authorization gate | Run `collect` without `--confirm-scope` | Passed; command exits nonzero and does not collect. |
| Malformed input | Analyze invalid JSON | Passed; command exits nonzero rather than producing a misleading report. |
| Collector completeness | Fake-client integration collection | Passed; API manifest, completeness state, warnings, read-only metadata, and SHA-256 integrity are emitted. |
| Package and code quality | Pytest, Ruff, Python compilation, wheel build, wheel archive test | Passed in the release-candidate validation. |

## False-positive assessment

The negative-control matrix produced **zero unexpected findings** for conditioned external trust, scoped least privilege, explicit deny-only policies, service-principal trust, and empty snapshots. This is strong evidence that the current basic rules do not indiscriminately flag every IAM policy or trust policy.

However, a zero-false-positive result on a small synthetic matrix is not the same as a production false-positive rate. The tool still uses static snapshot reasoning and does not yet evaluate every AWS authorization input. In particular, a PassRole chain can remain risky even when it has conditions if the approved role is itself highly privileged or if other service constraints are weak. The new medium advisory behavior is therefore a reduction in severity overstatement, not proof that the relationship is safe.

Collection quality is explicit. A snapshot records per-API status, warnings, a completeness flag, and an integrity digest. The analyzer propagates this into `metadata.context_quality`, allowing downstream workflows to reject or flag partial assessments.

The current findings should be interpreted as follows:

> A ZeroX IAMScope finding is an evidence-backed risk indicator and prioritization signal, not an exploitability guarantee.

## What is working well for daily use

The strongest daily-use properties are reproducibility, offline analysis, stable finding identifiers, evidence attached to findings, baseline comparison, SARIF output, severity-gated CI behavior, and remediation artifacts that are reviewable rather than automatically applied. These features reduce the operational friction between a security assessment and an engineering ticket or pull request.

The safety model is also appropriate for an early professional tool. Analysis defaults to local snapshots, live collection requires explicit scope confirmation, the collector is intended to be read-only, secret values are not collected, and remediation is not executed automatically. These boundaries are important because convenience features should not silently turn an assessment tool into a mutation or data-access tool.

## Remaining limitations before claiming “best”

| Limitation | Why it matters | Required next improvement |
|---|---|---|
| No full AWS authorization simulator | Identity, resource, boundary, SCP, session, and explicit-deny interactions can change effective access. | Integrate or reproduce a documented policy-evaluation layer and clearly label uncertain paths. |
| Limited service coverage | Current workload and resource coverage is not equivalent to full AWS inventory. | Add EC2, ECS, EKS, KMS, SQS, SNS, Secrets Manager metadata, API Gateway, Organizations, SCP, and resource-policy context incrementally. |
| Static escalation library | New AWS services and techniques can create paths not covered by current rules. | Use a versioned rule registry with source references, test fixtures, and a review process for every rule. |
| Conditional trust analysis is shallow | Presence of any condition currently suppresses the unconditioned external-trust finding without proving the condition is sufficient. | Evaluate condition keys and values semantically, including organization, external ID, source identity, and service constraints. |
| Limited negative corpus | Synthetic fixtures do not represent the diversity of real enterprise policies. | Build anonymized policy corpora and controlled LocalStack or test-account integration cases. |
| Collector depth and scale | Per-API status and partial-snapshot warnings now exist, but broad service coverage, throttling telemetry, and large-organization scale testing remain incomplete. | Add permission requirements, retry metrics, pagination diagnostics, and scale benchmarks across supported services. |
| Remediation templates | Generated Terraform and AWS CLI are useful starting points but cannot be applied unchanged safely. | Add policy diffs, rollback blocks, provider-specific validation, and explicit unsupported-state warnings. |

## Release recommendation

**Recommendation: do not yet market ZeroX IAMScope as the best cloud-security tool overall.** It is ready to be described as a **tested v3.0 release candidate for evidence-first AWS IAM and attack-path analysis**. The current implementation is suitable for controlled internal evaluation, fixture-based demonstrations, and feedback from experienced cloud-security engineers, provided the limitations above are stated clearly.

Before public GitHub and LinkedIn publication, I recommend local review of the expert walkthrough, one controlled test-account or LocalStack validation cycle, and confirmation that the remaining limitations are clearly understood. Publication can honestly emphasize the tool’s focused workflow rather than making an unsupported claim of universal superiority.

## References

[1]: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html "AWS IAM Access Analyzer policy validation"

[2]: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html "AWS cross-account policy evaluation logic"

[3]: https://github.com/prowler-cloud/prowler "Prowler open-source cloud security platform"

[4]: https://github.com/nccgroup/PMapper "NCC Group PMapper"

[5]: https://github.com/BishopFox/cloudfox "Bishop Fox CloudFox"

The release also includes a local scale regression with 500 scoped role principals. It confirms that the analyzer produces no false findings and completes within the repository’s two-second local budget on the validation environment. This is a baseline, not a claim about organization-scale production performance.
