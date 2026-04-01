"""Azure RBAC audit engine — role assignment analysis, over-privilege detection, grouped permission modelling."""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class AssignmentScope(Enum):
    MANAGEMENT_GROUP = "management_group"
    SUBSCRIPTION = "subscription"
    RESOURCE_GROUP = "resource_group"
    RESOURCE = "resource"


class PrincipalType(Enum):
    USER = "user"
    GROUP = "group"
    SERVICE_PRINCIPAL = "service_principal"
    MANAGED_IDENTITY = "managed_identity"


class PrivilegeLevel(Enum):
    OWNER = "owner"
    CONTRIBUTOR = "contributor"
    READER = "reader"
    CUSTOM = "custom"


class AssignmentRisk(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


PRIVILEGED_ROLES = {"owner", "contributor", "user_access_administrator"}


@dataclass
class RoleAssignment:
    assignment_id: str
    principal_id: str
    principal_type: PrincipalType
    role_name: str
    scope: AssignmentScope
    scope_id: str
    privilege_level: PrivilegeLevel = PrivilegeLevel.CUSTOM
    is_pim_eligible: bool = False
    pim_duration_hours: Optional[int] = None
    description: str = ""

    def is_individual(self) -> bool:
        return self.principal_type == PrincipalType.USER

    def is_privileged(self) -> bool:
        return self.role_name.lower() in PRIVILEGED_ROLES

    def risk_level(self) -> AssignmentRisk:
        if self.is_individual() and self.is_privileged():
            return AssignmentRisk.CRITICAL
        if self.is_individual() and self.scope in (AssignmentScope.SUBSCRIPTION, AssignmentScope.MANAGEMENT_GROUP):
            return AssignmentRisk.HIGH
        if self.is_privileged() and not self.is_pim_eligible:
            return AssignmentRisk.MEDIUM
        return AssignmentRisk.LOW

    def needs_pim(self) -> bool:
        return self.is_privileged() and not self.is_pim_eligible

    def to_grouped_recommendation(self) -> str:
        if self.is_individual():
            return (
                f"Replace individual assignment for {self.principal_id} with "
                f"group-based '{self.role_name}' assignment at {self.scope.value} scope"
            )
        return "No change required — already group/service-principal based"


@dataclass
class RbacAuditResult:
    subscription_id: str
    total_assignments: int = 0
    individual_assignments: int = 0
    group_assignments: int = 0
    service_principal_assignments: int = 0
    over_privileged_count: int = 0
    pim_eligible_count: int = 0
    critical_risk_count: int = 0
    high_risk_count: int = 0

    def individual_pct(self) -> float:
        if self.total_assignments == 0:
            return 0.0
        return round(self.individual_assignments / self.total_assignments * 100, 1)

    def group_coverage_pct(self) -> float:
        grouped = self.group_assignments + self.service_principal_assignments
        if self.total_assignments == 0:
            return 0.0
        return round(grouped / self.total_assignments * 100, 1)

    def is_compliant(self, max_individual_pct: float = 20.0) -> bool:
        return self.individual_pct() <= max_individual_pct and self.critical_risk_count == 0

    def compliance_summary(self) -> dict:
        return {
            "subscription_id": self.subscription_id,
            "total_assignments": self.total_assignments,
            "individual_pct": self.individual_pct(),
            "group_coverage_pct": self.group_coverage_pct(),
            "critical_risk_count": self.critical_risk_count,
            "high_risk_count": self.high_risk_count,
            "is_compliant": self.is_compliant(),
        }


class RbacAuditEngine:
    """Audits Azure RBAC assignments and recommends grouped permission redesigns."""

    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id
        self._assignments: list[RoleAssignment] = []
        self._audit_results: dict[str, RbacAuditResult] = {}

    def register_assignment(self, assignment: RoleAssignment) -> None:
        self._assignments.append(assignment)

    def audit_subscription(self, subscription_id: str) -> RbacAuditResult:
        sub_assignments = [a for a in self._assignments if a.scope_id == subscription_id]
        result = RbacAuditResult(subscription_id=subscription_id)
        result.total_assignments = len(sub_assignments)

        for a in sub_assignments:
            if a.principal_type == PrincipalType.USER:
                result.individual_assignments += 1
            elif a.principal_type == PrincipalType.GROUP:
                result.group_assignments += 1
            elif a.principal_type in (PrincipalType.SERVICE_PRINCIPAL, PrincipalType.MANAGED_IDENTITY):
                result.service_principal_assignments += 1

            if a.is_privileged():
                result.over_privileged_count += 1

            if a.is_pim_eligible:
                result.pim_eligible_count += 1

            risk = a.risk_level()
            if risk == AssignmentRisk.CRITICAL:
                result.critical_risk_count += 1
            elif risk == AssignmentRisk.HIGH:
                result.high_risk_count += 1

        self._audit_results[subscription_id] = result
        return result

    def get_high_risk_assignments(self, subscription_id: str) -> list[RoleAssignment]:
        return [
            a for a in self._assignments
            if a.scope_id == subscription_id
            and a.risk_level() in (AssignmentRisk.HIGH, AssignmentRisk.CRITICAL)
        ]

    def get_individual_assignments(self, subscription_id: str) -> list[RoleAssignment]:
        return [
            a for a in self._assignments
            if a.scope_id == subscription_id and a.is_individual()
        ]

    def get_pim_candidates(self, subscription_id: str) -> list[RoleAssignment]:
        return [
            a for a in self._assignments
            if a.scope_id == subscription_id and a.needs_pim()
        ]

    def remediation_recommendations(self, subscription_id: str) -> list[str]:
        recs = []
        for a in self.get_individual_assignments(subscription_id):
            recs.append(a.to_grouped_recommendation())
        for a in self.get_pim_candidates(subscription_id):
            recs.append(
                f"Enable PIM for privileged role '{a.role_name}' on "
                f"{a.principal_id} with time-bound activation"
            )
        return recs

    def multi_subscription_summary(self, subscription_ids: list[str]) -> dict:
        results = {sid: self.audit_subscription(sid) for sid in subscription_ids}
        total_assignments = sum(r.total_assignments for r in results.values())
        total_individual = sum(r.individual_assignments for r in results.values())
        total_critical = sum(r.critical_risk_count for r in results.values())
        return {
            "tenant_id": self.tenant_id,
            "subscriptions_audited": len(subscription_ids),
            "total_assignments": total_assignments,
            "total_individual_assignments": total_individual,
            "total_critical_risk": total_critical,
            "compliant_subscriptions": sum(1 for r in results.values() if r.is_compliant()),
            "per_subscription": {sid: r.compliance_summary() for sid, r in results.items()},
        }
