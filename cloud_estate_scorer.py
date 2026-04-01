"""Cloud estate security scorer — Secure Score simulation, CIS benchmark gap analysis, remediation roadmap."""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class SecurityDomain(Enum):
    IDENTITY = "identity"
    NETWORK = "network"
    DATA_PROTECTION = "data_protection"
    PRIVILEGED_ACCESS = "privileged_access"
    ENDPOINT = "endpoint"
    APPLICATIONS = "applications"
    INFRASTRUCTURE = "infrastructure"
    LOGGING = "logging"


class RecommendationSeverity(Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RemediationStatus(Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"
    DISMISSED = "dismissed"


class CisBenchmarkLevel(Enum):
    LEVEL_1 = 1
    LEVEL_2 = 2


@dataclass
class SecurityRecommendation:
    rec_id: str
    title: str
    domain: SecurityDomain
    severity: RecommendationSeverity
    max_score: float
    current_score: float
    affected_resources: int
    status: RemediationStatus = RemediationStatus.OPEN
    cis_level: Optional[CisBenchmarkLevel] = None
    description: str = ""

    def score_gap(self) -> float:
        return round(self.max_score - self.current_score, 2)

    def is_open(self) -> bool:
        return self.status == RemediationStatus.OPEN

    def is_high_impact(self) -> bool:
        return self.severity == RecommendationSeverity.HIGH and self.is_open()

    def achievable_score_gain(self) -> float:
        if self.status in (RemediationStatus.RESOLVED, RemediationStatus.DISMISSED):
            return 0.0
        return self.score_gap()


@dataclass
class FirewallConfig:
    firewall_id: str
    name: str
    sku: str
    threat_intel_mode: str = "Alert"
    idps_enabled: bool = False
    tls_inspection_enabled: bool = False
    dns_proxy_enabled: bool = False
    policy_rules_count: int = 0

    def is_premium(self) -> bool:
        return self.sku.lower() in ("premium", "standard")

    def has_advanced_protection(self) -> bool:
        return self.idps_enabled and self.tls_inspection_enabled

    def threat_intel_active(self) -> bool:
        return self.threat_intel_mode in ("Alert", "Deny")

    def governance_score(self) -> int:
        score = 0
        if self.is_premium():
            score += 30
        if self.idps_enabled:
            score += 25
        if self.tls_inspection_enabled:
            score += 20
        if self.dns_proxy_enabled:
            score += 15
        if self.threat_intel_active():
            score += 10
        return min(score, 100)


@dataclass
class CloudEstateAssessment:
    assessment_id: str
    subscription_id: str
    baseline_secure_score: float
    target_secure_score: float = 80.0
    _recommendations: list[SecurityRecommendation] = field(default_factory=list)

    def add_recommendation(self, rec: SecurityRecommendation) -> None:
        self._recommendations.append(rec)

    def current_secure_score(self) -> float:
        resolved_gain = sum(
            r.current_score for r in self._recommendations
            if r.status == RemediationStatus.RESOLVED
        )
        return round(min(self.baseline_secure_score + resolved_gain, 100.0), 1)

    def max_achievable_score(self) -> float:
        achievable_gain = sum(r.achievable_score_gain() for r in self._recommendations)
        return round(min(self.current_secure_score() + achievable_gain, 100.0), 1)

    def score_gap_to_target(self) -> float:
        return round(max(self.target_secure_score - self.current_secure_score(), 0.0), 1)

    def open_recommendations(self) -> list[SecurityRecommendation]:
        return [r for r in self._recommendations if r.is_open()]

    def high_impact_recommendations(self) -> list[SecurityRecommendation]:
        return [r for r in self._recommendations if r.is_high_impact()]

    def recommendations_by_domain(self, domain: SecurityDomain) -> list[SecurityRecommendation]:
        return [r for r in self._recommendations if r.domain == domain]

    def resolve_recommendation(self, rec_id: str) -> bool:
        for r in self._recommendations:
            if r.rec_id == rec_id:
                r.status = RemediationStatus.RESOLVED
                return True
        return False

    def accept_risk(self, rec_id: str) -> bool:
        for r in self._recommendations:
            if r.rec_id == rec_id:
                r.status = RemediationStatus.ACCEPTED_RISK
                return True
        return False

    def cis_compliant_count(self, level: CisBenchmarkLevel) -> int:
        return sum(
            1 for r in self._recommendations
            if r.cis_level == level and r.status == RemediationStatus.RESOLVED
        )

    def cis_gap_count(self, level: CisBenchmarkLevel) -> int:
        return sum(
            1 for r in self._recommendations
            if r.cis_level == level and r.status not in (RemediationStatus.RESOLVED, RemediationStatus.ACCEPTED_RISK)
        )

    def prioritised_remediation_roadmap(self) -> list[dict]:
        open_recs = self.open_recommendations()
        sorted_recs = sorted(
            open_recs,
            key=lambda r: (
                r.severity != RecommendationSeverity.HIGH,
                -r.achievable_score_gain(),
                r.affected_resources == 0,
            ),
        )
        roadmap = []
        for i, r in enumerate(sorted_recs, 1):
            roadmap.append({
                "priority": i,
                "rec_id": r.rec_id,
                "title": r.title,
                "domain": r.domain.value,
                "severity": r.severity.value,
                "score_gain": r.achievable_score_gain(),
                "affected_resources": r.affected_resources,
            })
        return roadmap

    def estate_summary(self) -> dict:
        return {
            "assessment_id": self.assessment_id,
            "subscription_id": self.subscription_id,
            "baseline_secure_score": self.baseline_secure_score,
            "current_secure_score": self.current_secure_score(),
            "max_achievable_score": self.max_achievable_score(),
            "target_secure_score": self.target_secure_score,
            "score_gap_to_target": self.score_gap_to_target(),
            "total_recommendations": len(self._recommendations),
            "open_recommendations": len(self.open_recommendations()),
            "high_impact_open": len(self.high_impact_recommendations()),
        }
