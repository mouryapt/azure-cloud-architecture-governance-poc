"""Azure governance policy assessor — policy coverage evaluation, compliance scoring, dev/test/prod drift detection."""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class PolicyCategory(Enum):
    TAGGING = "tagging"
    NETWORKING = "networking"
    IDENTITY = "identity"
    DATA_RESIDENCY = "data_residency"
    SECURITY = "security"
    COST = "cost"
    DIAGNOSTIC = "diagnostic"


class PolicyEffect(Enum):
    DENY = "deny"
    AUDIT = "audit"
    APPEND = "append"
    MODIFY = "modify"
    DISABLED = "disabled"


class PolicyScope(Enum):
    MANAGEMENT_GROUP = "management_group"
    SUBSCRIPTION = "subscription"
    RESOURCE_GROUP = "resource_group"


class ComplianceState(Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    EXEMPT = "exempt"
    UNKNOWN = "unknown"


@dataclass
class PolicyDefinition:
    policy_id: str
    display_name: str
    category: PolicyCategory
    effect: PolicyEffect
    description: str = ""

    def is_enforcing(self) -> bool:
        return self.effect in (PolicyEffect.DENY, PolicyEffect.MODIFY, PolicyEffect.APPEND)

    def is_auditing_only(self) -> bool:
        return self.effect == PolicyEffect.AUDIT


@dataclass
class PolicyAssignment:
    assignment_id: str
    policy_id: str
    scope: PolicyScope
    scope_id: str
    environment: str
    compliance_state: ComplianceState = ComplianceState.UNKNOWN
    non_compliant_resources: int = 0
    total_resources: int = 0
    exemptions: int = 0

    def compliance_pct(self) -> float:
        if self.total_resources == 0:
            return 100.0
        compliant = self.total_resources - self.non_compliant_resources
        return round(compliant / self.total_resources * 100, 1)

    def is_fully_compliant(self) -> bool:
        return self.compliance_state == ComplianceState.COMPLIANT and self.non_compliant_resources == 0

    def has_excessive_exemptions(self, threshold: int = 5) -> bool:
        return self.exemptions > threshold


@dataclass
class EnvironmentPolicyDrift:
    policy_id: str
    environments_covered: list[str] = field(default_factory=list)
    environments_missing: list[str] = field(default_factory=list)

    def has_drift(self) -> bool:
        return len(self.environments_missing) > 0

    def drift_severity(self) -> str:
        if not self.has_drift():
            return "none"
        if "prod" in self.environments_missing:
            return "critical"
        if len(self.environments_missing) >= 2:
            return "high"
        return "medium"


class GovernancePolicyAssessor:
    """Evaluates Azure Policy coverage, compliance scores, and cross-environment governance drift."""

    def __init__(self, organisation: str, environments: Optional[list[str]] = None):
        self.organisation = organisation
        self.environments = environments or ["dev", "test", "prod"]
        self._policies: dict[str, PolicyDefinition] = {}
        self._assignments: list[PolicyAssignment] = []

    def register_policy(self, policy: PolicyDefinition) -> None:
        self._policies[policy.policy_id] = policy

    def register_assignment(self, assignment: PolicyAssignment) -> None:
        self._assignments.append(assignment)

    def get_policy(self, policy_id: str) -> Optional[PolicyDefinition]:
        return self._policies.get(policy_id)

    def assignments_for_environment(self, env: str) -> list[PolicyAssignment]:
        return [a for a in self._assignments if a.environment == env]

    def coverage_by_category(self, environment: str) -> dict[str, int]:
        env_assignments = self.assignments_for_environment(environment)
        coverage: dict[str, int] = {cat.value: 0 for cat in PolicyCategory}
        for a in env_assignments:
            policy = self.get_policy(a.policy_id)
            if policy:
                coverage[policy.category.value] += 1
        return coverage

    def overall_compliance_score(self, environment: str) -> float:
        env_assignments = self.assignments_for_environment(environment)
        if not env_assignments:
            return 0.0
        scores = [a.compliance_pct() for a in env_assignments]
        return round(sum(scores) / len(scores), 1)

    def non_compliant_assignments(self, environment: str) -> list[PolicyAssignment]:
        return [
            a for a in self.assignments_for_environment(environment)
            if not a.is_fully_compliant()
        ]

    def detect_environment_drift(self) -> list[EnvironmentPolicyDrift]:
        drift_results = []
        for policy_id in self._policies:
            covered = {a.environment for a in self._assignments if a.policy_id == policy_id}
            missing = [env for env in self.environments if env not in covered]
            drift = EnvironmentPolicyDrift(
                policy_id=policy_id,
                environments_covered=list(covered),
                environments_missing=missing,
            )
            drift_results.append(drift)
        return drift_results

    def critical_drift_policies(self) -> list[EnvironmentPolicyDrift]:
        return [d for d in self.detect_environment_drift() if d.drift_severity() == "critical"]

    def enforcing_policy_count(self, environment: str) -> int:
        count = 0
        for a in self.assignments_for_environment(environment):
            policy = self.get_policy(a.policy_id)
            if policy and policy.is_enforcing():
                count += 1
        return count

    def governance_summary(self) -> dict:
        summary: dict = {"organisation": self.organisation, "environments": {}}
        for env in self.environments:
            summary["environments"][env] = {
                "total_assignments": len(self.assignments_for_environment(env)),
                "compliance_score": self.overall_compliance_score(env),
                "non_compliant_count": len(self.non_compliant_assignments(env)),
                "enforcing_policies": self.enforcing_policy_count(env),
                "category_coverage": self.coverage_by_category(env),
            }
        drift = self.detect_environment_drift()
        summary["drift_detected"] = sum(1 for d in drift if d.has_drift())
        summary["critical_drift_policies"] = len(self.critical_drift_policies())
        return summary

    def remediation_priority_list(self) -> list[dict]:
        priorities = []
        for env in self.environments:
            for a in self.non_compliant_assignments(env):
                policy = self.get_policy(a.policy_id)
                priorities.append({
                    "environment": env,
                    "policy_id": a.policy_id,
                    "policy_name": policy.display_name if policy else "Unknown",
                    "non_compliant_resources": a.non_compliant_resources,
                    "compliance_pct": a.compliance_pct(),
                    "priority": "critical" if env == "prod" and a.non_compliant_resources > 0 else "medium",
                })
        return sorted(priorities, key=lambda x: (x["priority"] != "critical", x["compliance_pct"]))
