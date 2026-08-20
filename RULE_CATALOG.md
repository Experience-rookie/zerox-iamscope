# ZeroX IAMScope Rule Governance Catalog

This catalog is the review contract for the current rules engine. A rule is not complete when it detects a pattern; it is complete when it has a documented threat model, evidence expectation, safe negative controls, severity rationale, remediation plan, and regression tests.

| Rule | Threat model | Evidence required | False-positive controls | Current severity |
|---|---|---|---|---|
| `CP-IAM-PE-001` | PassRole combined with Lambda creation may attach a more privileged execution role to attacker-controlled code. | Principal ARN, effective actions, PassRole resource, conditions, target workload capability. | Explicit deny filtering, non-wildcard resource plus service condition lowers to medium advisory. | High or medium advisory when constrained. |
| `CP-IAM-PE-002` | PassRole combined with EC2 launch may attach a privileged instance profile to attacker-controlled compute. | Principal ARN, effective actions, PassRole resource, launch constraints, profile context. | Explicit deny filtering and future semantic evaluation of image, subnet, tag, and profile conditions. | High or medium advisory when constrained. |
| `CP-IAM-PE-003` | Broad IAM policy mutation may allow self-escalation or modification of another identity. | Policy-management action, effective resource scope, principal ARN, deny and boundary context. | Explicit deny filtering; future SCP and permission-boundary evaluation required. | Critical. |
| `CP-IAM-PE-004` | User and access-key creation may create durable credentials outside the intended lifecycle. | Effective CreateUser and CreateAccessKey actions, principal type, resource scope, conditions. | Approved provisioning identities must be reviewed as exceptions; future workflow-owner metadata needed. | High. |
| `CP-IAM-PE-005` | A multi-hop role path may reach a role with a known escalation capability. | Source principal, intermediate trust, target role, effective actions, path edges, conditions. | Current result is a static path indicator; it must not be described as confirmed reachability without full authorization context. | High. |
| `CP-IAM-001` | Wildcard AWS trust may allow unintended principals to assume a role. | Exact trust statement, principal value, conditions, role ARN. | Service principals are not treated as external AWS accounts; condition presence is recorded. | High. |
| `CP-IAM-XACCT-001` | External-account trust without visible conditions creates an unconstrained account boundary. | Trusted account, target role, trust statement, condition map, account context. | Conditioned external trust is a negative control; semantic condition evaluation remains a hardening item. | High. |
| `CP-DATA-001` | A sensitive resource is publicly reachable. | Resource ARN, service, public status, sensitivity classification, resource-policy evidence. | Requires both public and sensitive markers; classification quality must be verified by the owner. | Critical. |
| `CP-DATA-002` | A public resource lacks encryption-at-rest metadata. | Resource ARN, service, public status, encryption metadata. | Requires explicit `encrypted: false`; unknown encryption is not treated as false. | High. |

## Rule review process

Every rule change must add or update at least one positive fixture, one negative control, one evidence assertion, one remediation assertion, and one entry in this catalog. Severity changes must document the contextual reason and update the release notes.

Rule identifiers are stable API surface. Do not reuse an identifier for a materially different threat model. If evidence quality is insufficient, the engine should lower confidence or mark the context incomplete rather than silently upgrading severity.

## Current governance limitations

The catalog documents static analysis behavior, not complete AWS authorization semantics. SCPs, permission boundaries, session policies, resource policies, federation context, and service-specific conditions require additional evaluation before a finding can be described as a confirmed reachable attack path. The tool should preserve that distinction in reports and walkthroughs.
