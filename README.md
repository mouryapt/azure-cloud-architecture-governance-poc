# Azure Cloud Architecture Governance POC

A Python proof-of-concept demonstrating enterprise Azure cloud architecture governance capabilities — RBAC audit and redesign, governance policy assessment, and cloud estate security scoring.

## Modules

### `rbac_audit_engine.py`
Azure RBAC audit engine with grouped permission modelling:
- `RbacAuditEngine` — multi-subscription RBAC audit, individual vs grouped assignment analysis
- `RoleAssignment` — risk level classification (CRITICAL/HIGH/MEDIUM/LOW), PIM candidacy detection
- `RbacAuditResult` — compliance scoring, individual percentage tracking, remediation recommendations

### `governance_policy_assessor.py`
Azure Policy coverage and cross-environment drift detection:
- `GovernancePolicyAssessor` — per-environment compliance scoring, category coverage analysis
- `PolicyDefinition` — enforcing vs auditing policy classification
- `PolicyAssignment` — compliance percentage calculation, excessive exemption detection
- `EnvironmentPolicyDrift` — dev/test/prod consistency analysis, drift severity assessment

### `cloud_estate_scorer.py`
Cloud estate security scoring and remediation roadmap generation:
- `CloudEstateAssessment` — Secure Score simulation, gap-to-target tracking, prioritised remediation roadmap
- `SecurityRecommendation` — domain-based classification, achievable score gain calculation
- `FirewallConfig` — Azure Firewall Premium governance scoring (IDPS, TLS inspection, threat intel)

## Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

79 tests covering all modules.

## Skills Demonstrated

- Azure RBAC architecture redesign (individual → grouped permission models)
- PIM-based privileged access governance
- Azure Policy coverage assessment across dev/test/prod environments
- Cloud estate security posture scoring (CIS Benchmark alignment)
- Virtual firewall governance evaluation
- Prioritised remediation roadmap generation
