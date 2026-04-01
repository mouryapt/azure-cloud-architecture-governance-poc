"""Tests for Azure Cloud Architecture Governance POC — RBAC audit, policy assessment, estate scoring."""

import pytest
from rbac_audit_engine import (
    RbacAuditEngine, RoleAssignment, RbacAuditResult,
    AssignmentScope, PrincipalType, PrivilegeLevel, AssignmentRisk,
)
from governance_policy_assessor import (
    GovernancePolicyAssessor, PolicyDefinition, PolicyAssignment,
    PolicyCategory, PolicyEffect, PolicyScope, ComplianceState, EnvironmentPolicyDrift,
)
from cloud_estate_scorer import (
    CloudEstateAssessment, SecurityRecommendation, FirewallConfig,
    SecurityDomain, RecommendationSeverity, RemediationStatus, CisBenchmarkLevel,
)


# ─── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture
def engine():
    eng = RbacAuditEngine("tenant-001")

    # Subscription A — mix of individual + group + service principal assignments
    assignments = [
        RoleAssignment("a1", "user-alice", PrincipalType.USER, "owner",
                       AssignmentScope.SUBSCRIPTION, "sub-A", PrivilegeLevel.OWNER),
        RoleAssignment("a2", "user-bob", PrincipalType.USER, "contributor",
                       AssignmentScope.SUBSCRIPTION, "sub-A", PrivilegeLevel.CONTRIBUTOR),
        RoleAssignment("a3", "grp-devs", PrincipalType.GROUP, "contributor",
                       AssignmentScope.SUBSCRIPTION, "sub-A", PrivilegeLevel.CONTRIBUTOR),
        RoleAssignment("a4", "sp-pipeline", PrincipalType.SERVICE_PRINCIPAL, "reader",
                       AssignmentScope.RESOURCE_GROUP, "sub-A", PrivilegeLevel.READER),
        RoleAssignment("a5", "user-charlie", PrincipalType.USER, "reader",
                       AssignmentScope.RESOURCE_GROUP, "sub-A", PrivilegeLevel.READER,
                       is_pim_eligible=True, pim_duration_hours=4),
        RoleAssignment("a6", "grp-admins", PrincipalType.GROUP, "user_access_administrator",
                       AssignmentScope.MANAGEMENT_GROUP, "sub-A", PrivilegeLevel.OWNER,
                       is_pim_eligible=True),
    ]
    for a in assignments:
        eng.register_assignment(a)

    # Subscription B — mostly individual assignments (non-compliant)
    for i in range(8):
        eng.register_assignment(
            RoleAssignment(f"b{i}", f"user-{i}", PrincipalType.USER, "contributor",
                           AssignmentScope.SUBSCRIPTION, "sub-B", PrivilegeLevel.CONTRIBUTOR)
        )
    eng.register_assignment(
        RoleAssignment("b8", "grp-readonly", PrincipalType.GROUP, "reader",
                       AssignmentScope.SUBSCRIPTION, "sub-B", PrivilegeLevel.READER)
    )

    return eng


@pytest.fixture
def assessor():
    asssr = GovernancePolicyAssessor("Acme Corp", ["dev", "test", "prod"])

    policies = [
        PolicyDefinition("p-tag-001", "Require resource tags", PolicyCategory.TAGGING, PolicyEffect.DENY),
        PolicyDefinition("p-net-001", "Require private endpoints", PolicyCategory.NETWORKING, PolicyEffect.DENY),
        PolicyDefinition("p-sec-001", "Enable Defender for Cloud", PolicyCategory.SECURITY, PolicyEffect.AUDIT),
        PolicyDefinition("p-diag-001", "Require diagnostic settings", PolicyCategory.DIAGNOSTIC, PolicyEffect.APPEND),
        PolicyDefinition("p-id-001", "Require MFA for privileged roles", PolicyCategory.IDENTITY, PolicyEffect.DENY),
    ]
    for p in policies:
        asssr.register_policy(p)

    # dev: all 5 policies, all compliant
    for i, pid in enumerate(["p-tag-001", "p-net-001", "p-sec-001", "p-diag-001", "p-id-001"]):
        asssr.register_assignment(PolicyAssignment(
            f"dev-{i}", pid, PolicyScope.SUBSCRIPTION, "sub-dev", "dev",
            ComplianceState.COMPLIANT, non_compliant_resources=0, total_resources=10,
        ))

    # test: 4 policies, one partially non-compliant
    for i, pid in enumerate(["p-tag-001", "p-net-001", "p-sec-001", "p-diag-001"]):
        nc = 2 if pid == "p-net-001" else 0
        asssr.register_assignment(PolicyAssignment(
            f"test-{i}", pid, PolicyScope.SUBSCRIPTION, "sub-test", "test",
            ComplianceState.NON_COMPLIANT if nc else ComplianceState.COMPLIANT,
            non_compliant_resources=nc, total_resources=10,
        ))

    # prod: 3 policies, one with non-compliant resources
    for i, pid in enumerate(["p-tag-001", "p-sec-001", "p-diag-001"]):
        nc = 5 if pid == "p-sec-001" else 0
        asssr.register_assignment(PolicyAssignment(
            f"prod-{i}", pid, PolicyScope.SUBSCRIPTION, "sub-prod", "prod",
            ComplianceState.NON_COMPLIANT if nc else ComplianceState.COMPLIANT,
            non_compliant_resources=nc, total_resources=20,
        ))

    return asssr


@pytest.fixture
def assessment():
    a = CloudEstateAssessment("assess-001", "sub-prod", baseline_secure_score=47.0, target_secure_score=80.0)

    recs = [
        SecurityRecommendation("r1", "Enable MFA for privileged users", SecurityDomain.IDENTITY,
                               RecommendationSeverity.HIGH, 10.0, 0.0, 12,
                               cis_level=CisBenchmarkLevel.LEVEL_1),
        SecurityRecommendation("r2", "Remediate vulnerabilities on VMs", SecurityDomain.INFRASTRUCTURE,
                               RecommendationSeverity.HIGH, 8.0, 0.0, 45,
                               cis_level=CisBenchmarkLevel.LEVEL_1),
        SecurityRecommendation("r3", "Enable NSG flow logs", SecurityDomain.NETWORK,
                               RecommendationSeverity.MEDIUM, 5.0, 2.5, 8,
                               cis_level=CisBenchmarkLevel.LEVEL_2),
        SecurityRecommendation("r4", "Encrypt data at rest", SecurityDomain.DATA_PROTECTION,
                               RecommendationSeverity.HIGH, 7.0, 0.0, 20,
                               cis_level=CisBenchmarkLevel.LEVEL_1),
        SecurityRecommendation("r5", "Enable audit logging", SecurityDomain.LOGGING,
                               RecommendationSeverity.MEDIUM, 4.0, 4.0, 0,
                               RemediationStatus.RESOLVED, CisBenchmarkLevel.LEVEL_1),
        SecurityRecommendation("r6", "Configure Just-in-Time VM access", SecurityDomain.PRIVILEGED_ACCESS,
                               RecommendationSeverity.HIGH, 9.0, 0.0, 15,
                               cis_level=CisBenchmarkLevel.LEVEL_2),
    ]
    for r in recs:
        a.add_recommendation(r)

    return a


# ─── RoleAssignment ───────────────────────────────────────────────────────────

class TestRoleAssignment:
    def test_individual_user_is_individual(self):
        a = RoleAssignment("x", "user-x", PrincipalType.USER, "reader",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        assert a.is_individual() is True

    def test_group_not_individual(self):
        a = RoleAssignment("x", "grp-x", PrincipalType.GROUP, "reader",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        assert a.is_individual() is False

    def test_owner_is_privileged(self):
        a = RoleAssignment("x", "u", PrincipalType.USER, "owner",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        assert a.is_privileged() is True

    def test_reader_not_privileged(self):
        a = RoleAssignment("x", "u", PrincipalType.USER, "reader",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        assert a.is_privileged() is False

    def test_individual_owner_is_critical_risk(self):
        a = RoleAssignment("x", "u", PrincipalType.USER, "owner",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        assert a.risk_level() == AssignmentRisk.CRITICAL

    def test_individual_reader_at_rg_is_low_risk(self):
        a = RoleAssignment("x", "u", PrincipalType.USER, "reader",
                           AssignmentScope.RESOURCE_GROUP, "sub-1")
        assert a.risk_level() == AssignmentRisk.LOW

    def test_individual_reader_at_subscription_is_high_risk(self):
        a = RoleAssignment("x", "u", PrincipalType.USER, "reader",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        assert a.risk_level() == AssignmentRisk.HIGH

    def test_needs_pim_owner_without_pim(self):
        a = RoleAssignment("x", "u", PrincipalType.USER, "owner",
                           AssignmentScope.SUBSCRIPTION, "sub-1", is_pim_eligible=False)
        assert a.needs_pim() is True

    def test_needs_pim_false_when_pim_enabled(self):
        a = RoleAssignment("x", "u", PrincipalType.USER, "owner",
                           AssignmentScope.SUBSCRIPTION, "sub-1", is_pim_eligible=True)
        assert a.needs_pim() is False

    def test_grouped_recommendation_for_individual(self):
        a = RoleAssignment("x", "user-alice", PrincipalType.USER, "contributor",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        rec = a.to_grouped_recommendation()
        assert "Replace individual assignment" in rec
        assert "user-alice" in rec

    def test_grouped_recommendation_for_group_no_change(self):
        a = RoleAssignment("x", "grp-devs", PrincipalType.GROUP, "contributor",
                           AssignmentScope.SUBSCRIPTION, "sub-1")
        rec = a.to_grouped_recommendation()
        assert "No change required" in rec


# ─── RbacAuditEngine ─────────────────────────────────────────────────────────

class TestRbacAuditEngine:
    def test_audit_subscription_counts(self, engine):
        result = engine.audit_subscription("sub-A")
        assert result.total_assignments == 6
        assert result.individual_assignments == 3  # alice, bob, charlie
        assert result.group_assignments == 2  # grp-devs, grp-admins
        assert result.service_principal_assignments == 1  # sp-pipeline

    def test_individual_pct(self, engine):
        result = engine.audit_subscription("sub-A")
        assert result.individual_pct() == pytest.approx(50.0)

    def test_group_coverage_pct(self, engine):
        result = engine.audit_subscription("sub-A")
        assert result.group_coverage_pct() == pytest.approx(50.0)

    def test_is_compliant_false_high_individual(self, engine):
        result = engine.audit_subscription("sub-A")
        assert result.is_compliant(max_individual_pct=20.0) is False

    def test_critical_risk_count(self, engine):
        result = engine.audit_subscription("sub-A")
        # alice (user+owner) and bob (user+contributor at subscription scope)
        assert result.critical_risk_count >= 1

    def test_sub_b_mostly_individual(self, engine):
        result = engine.audit_subscription("sub-B")
        assert result.individual_assignments == 8
        assert result.group_assignments == 1
        assert result.is_compliant(max_individual_pct=20.0) is False

    def test_get_high_risk_assignments(self, engine):
        high_risk = engine.get_high_risk_assignments("sub-A")
        assert len(high_risk) > 0
        for a in high_risk:
            assert a.risk_level() in (AssignmentRisk.HIGH, AssignmentRisk.CRITICAL)

    def test_get_individual_assignments(self, engine):
        individuals = engine.get_individual_assignments("sub-A")
        assert len(individuals) == 3
        for a in individuals:
            assert a.principal_type == PrincipalType.USER

    def test_get_pim_candidates(self, engine):
        pim_candidates = engine.get_pim_candidates("sub-A")
        # alice (owner, no PIM) and bob (contributor, no PIM) need PIM
        assert len(pim_candidates) >= 2
        for a in pim_candidates:
            assert a.needs_pim() is True

    def test_remediation_recommendations_not_empty(self, engine):
        engine.audit_subscription("sub-A")
        recs = engine.remediation_recommendations("sub-A")
        assert len(recs) > 0
        assert any("Replace individual" in r or "Enable PIM" in r for r in recs)

    def test_multi_subscription_summary(self, engine):
        summary = engine.multi_subscription_summary(["sub-A", "sub-B"])
        assert summary["subscriptions_audited"] == 2
        assert summary["total_assignments"] == 15  # 6 + 9
        assert "per_subscription" in summary

    def test_compliance_summary_structure(self, engine):
        result = engine.audit_subscription("sub-A")
        cs = result.compliance_summary()
        assert "total_assignments" in cs
        assert "individual_pct" in cs
        assert "is_compliant" in cs

    def test_over_privileged_count(self, engine):
        result = engine.audit_subscription("sub-A")
        # owner, contributor, contributor (group), user_access_admin (group) = 4 privileged
        assert result.over_privileged_count >= 3

    def test_pim_eligible_count(self, engine):
        result = engine.audit_subscription("sub-A")
        # charlie and grp-admins are PIM eligible
        assert result.pim_eligible_count == 2


# ─── PolicyDefinition ────────────────────────────────────────────────────────

class TestPolicyDefinition:
    def test_deny_is_enforcing(self):
        p = PolicyDefinition("p1", "Deny no-tag", PolicyCategory.TAGGING, PolicyEffect.DENY)
        assert p.is_enforcing() is True

    def test_audit_not_enforcing(self):
        p = PolicyDefinition("p1", "Audit logging", PolicyCategory.DIAGNOSTIC, PolicyEffect.AUDIT)
        assert p.is_enforcing() is False

    def test_audit_is_auditing_only(self):
        p = PolicyDefinition("p1", "Audit", PolicyCategory.SECURITY, PolicyEffect.AUDIT)
        assert p.is_auditing_only() is True

    def test_deny_not_auditing_only(self):
        p = PolicyDefinition("p1", "Deny", PolicyCategory.SECURITY, PolicyEffect.DENY)
        assert p.is_auditing_only() is False


# ─── PolicyAssignment ────────────────────────────────────────────────────────

class TestPolicyAssignment:
    def test_compliance_pct_full(self):
        a = PolicyAssignment("a1", "p1", PolicyScope.SUBSCRIPTION, "sub-1", "prod",
                             ComplianceState.COMPLIANT, non_compliant_resources=0, total_resources=10)
        assert a.compliance_pct() == 100.0

    def test_compliance_pct_partial(self):
        a = PolicyAssignment("a1", "p1", PolicyScope.SUBSCRIPTION, "sub-1", "prod",
                             ComplianceState.NON_COMPLIANT, non_compliant_resources=3, total_resources=10)
        assert a.compliance_pct() == pytest.approx(70.0)

    def test_compliance_pct_zero_resources(self):
        a = PolicyAssignment("a1", "p1", PolicyScope.SUBSCRIPTION, "sub-1", "prod",
                             total_resources=0)
        assert a.compliance_pct() == 100.0

    def test_is_fully_compliant_true(self):
        a = PolicyAssignment("a1", "p1", PolicyScope.SUBSCRIPTION, "sub-1", "prod",
                             ComplianceState.COMPLIANT, non_compliant_resources=0, total_resources=5)
        assert a.is_fully_compliant() is True

    def test_is_fully_compliant_false_with_nc_resources(self):
        a = PolicyAssignment("a1", "p1", PolicyScope.SUBSCRIPTION, "sub-1", "prod",
                             ComplianceState.COMPLIANT, non_compliant_resources=2, total_resources=5)
        assert a.is_fully_compliant() is False

    def test_excessive_exemptions(self):
        a = PolicyAssignment("a1", "p1", PolicyScope.SUBSCRIPTION, "sub-1", "prod", exemptions=6)
        assert a.has_excessive_exemptions(threshold=5) is True

    def test_no_excessive_exemptions(self):
        a = PolicyAssignment("a1", "p1", PolicyScope.SUBSCRIPTION, "sub-1", "prod", exemptions=3)
        assert a.has_excessive_exemptions(threshold=5) is False


# ─── GovernancePolicyAssessor ────────────────────────────────────────────────

class TestGovernancePolicyAssessor:
    def test_dev_compliance_score_100(self, assessor):
        score = assessor.overall_compliance_score("dev")
        assert score == 100.0

    def test_test_compliance_score_below_100(self, assessor):
        score = assessor.overall_compliance_score("test")
        # p-net-001 has 2/10 non-compliant = 80%, rest 100%; avg = (100+80+100+100)/4 = 95%
        assert score == pytest.approx(95.0)

    def test_prod_compliance_score(self, assessor):
        # p-tag-001: 100%, p-sec-001: 15/20=75%, p-diag-001: 100% => avg = (100+75+100)/3 = 91.67
        score = assessor.overall_compliance_score("prod")
        assert score == pytest.approx(91.7, abs=0.1)

    def test_non_compliant_assignments_dev_empty(self, assessor):
        nc = assessor.non_compliant_assignments("dev")
        assert len(nc) == 0

    def test_non_compliant_assignments_prod(self, assessor):
        nc = assessor.non_compliant_assignments("prod")
        assert len(nc) == 1
        assert nc[0].policy_id == "p-sec-001"

    def test_detect_environment_drift(self, assessor):
        drifts = assessor.detect_environment_drift()
        assert len(drifts) == 5  # one per policy

    def test_critical_drift_policies_missing_prod(self, assessor):
        critical = assessor.critical_drift_policies()
        # p-id-001 is missing from test and prod
        critical_ids = [d.policy_id for d in critical]
        assert "p-id-001" in critical_ids

    def test_enforcing_policy_count_dev(self, assessor):
        count = assessor.enforcing_policy_count("dev")
        # deny: p-tag-001, p-net-001, p-id-001 (3) + append: p-diag-001 (1) = 4
        assert count == 4

    def test_coverage_by_category_dev(self, assessor):
        coverage = assessor.coverage_by_category("dev")
        assert coverage["tagging"] == 1
        assert coverage["networking"] == 1
        assert coverage["security"] == 1

    def test_governance_summary_structure(self, assessor):
        summary = assessor.governance_summary()
        assert "organisation" in summary
        assert "dev" in summary["environments"]
        assert "prod" in summary["environments"]
        assert "critical_drift_policies" in summary

    def test_drift_has_drift_true(self):
        drift = EnvironmentPolicyDrift("p1", ["dev"], ["test", "prod"])
        assert drift.has_drift() is True
        assert drift.drift_severity() == "critical"

    def test_drift_no_drift(self):
        drift = EnvironmentPolicyDrift("p1", ["dev", "test", "prod"], [])
        assert drift.has_drift() is False
        assert drift.drift_severity() == "none"

    def test_remediation_priority_prod_first(self, assessor):
        priorities = assessor.remediation_priority_list()
        assert len(priorities) > 0
        prod_items = [p for p in priorities if p["environment"] == "prod"]
        assert len(prod_items) > 0


# ─── FirewallConfig ───────────────────────────────────────────────────────────

class TestFirewallConfig:
    def test_premium_is_premium(self):
        fw = FirewallConfig("fw-1", "AzFirewall-Prod", "Premium")
        assert fw.is_premium() is True

    def test_basic_not_premium(self):
        fw = FirewallConfig("fw-1", "AzFirewall-Dev", "Basic")
        assert fw.is_premium() is False

    def test_advanced_protection_both_enabled(self):
        fw = FirewallConfig("fw-1", "FW", "Premium", idps_enabled=True, tls_inspection_enabled=True)
        assert fw.has_advanced_protection() is True

    def test_advanced_protection_partial(self):
        fw = FirewallConfig("fw-1", "FW", "Premium", idps_enabled=True, tls_inspection_enabled=False)
        assert fw.has_advanced_protection() is False

    def test_governance_score_full(self):
        fw = FirewallConfig("fw-1", "FW", "Premium", threat_intel_mode="Deny",
                            idps_enabled=True, tls_inspection_enabled=True,
                            dns_proxy_enabled=True, policy_rules_count=50)
        assert fw.governance_score() == 100

    def test_governance_score_basic(self):
        fw = FirewallConfig("fw-1", "FW", "Basic")
        # No premium (0), no IDPS (0), no TLS (0), no DNS proxy (0), Alert mode (10)
        assert fw.governance_score() == 10

    def test_threat_intel_deny_active(self):
        fw = FirewallConfig("fw-1", "FW", "Standard", threat_intel_mode="Deny")
        assert fw.threat_intel_active() is True

    def test_threat_intel_off_not_active(self):
        fw = FirewallConfig("fw-1", "FW", "Standard", threat_intel_mode="Off")
        assert fw.threat_intel_active() is False


# ─── SecurityRecommendation ───────────────────────────────────────────────────

class TestSecurityRecommendation:
    def test_score_gap(self):
        r = SecurityRecommendation("r1", "Enable MFA", SecurityDomain.IDENTITY,
                                   RecommendationSeverity.HIGH, max_score=10.0, current_score=0.0, affected_resources=5)
        assert r.score_gap() == pytest.approx(10.0)

    def test_achievable_score_gain_open(self):
        r = SecurityRecommendation("r1", "Fix", SecurityDomain.NETWORK,
                                   RecommendationSeverity.MEDIUM, 5.0, 2.0, 3)
        assert r.achievable_score_gain() == pytest.approx(3.0)

    def test_achievable_score_gain_resolved(self):
        r = SecurityRecommendation("r1", "Fix", SecurityDomain.NETWORK,
                                   RecommendationSeverity.MEDIUM, 5.0, 2.0, 3,
                                   RemediationStatus.RESOLVED)
        assert r.achievable_score_gain() == 0.0

    def test_is_high_impact_true(self):
        r = SecurityRecommendation("r1", "Enable MFA", SecurityDomain.IDENTITY,
                                   RecommendationSeverity.HIGH, 10.0, 0.0, 5)
        assert r.is_high_impact() is True

    def test_is_high_impact_false_medium(self):
        r = SecurityRecommendation("r1", "Fix", SecurityDomain.NETWORK,
                                   RecommendationSeverity.MEDIUM, 5.0, 0.0, 3)
        assert r.is_high_impact() is False


# ─── CloudEstateAssessment ────────────────────────────────────────────────────

class TestCloudEstateAssessment:
    def test_current_secure_score_baseline(self, assessment):
        # r5 (logging) is already resolved with score 4.0
        score = assessment.current_secure_score()
        assert score == pytest.approx(47.0 + 4.0)

    def test_max_achievable_score(self, assessment):
        # All open recs gains: r1(10) + r2(8) + r3(2.5) + r4(7) + r6(9) = 36.5; r5 already resolved
        # baseline 47 + resolved 4 + achievable 36.5 = capped at 100
        score = assessment.max_achievable_score()
        assert score == pytest.approx(min(47.0 + 4.0 + 36.5, 100.0), abs=0.1)

    def test_score_gap_to_target(self, assessment):
        gap = assessment.score_gap_to_target()
        assert gap == pytest.approx(80.0 - 51.0, abs=0.1)

    def test_open_recommendations_count(self, assessment):
        open_recs = assessment.open_recommendations()
        assert len(open_recs) == 5  # r5 is resolved

    def test_high_impact_recommendations(self, assessment):
        hi = assessment.high_impact_recommendations()
        assert len(hi) == 4  # r1, r2, r4, r6 are HIGH severity and open
        for r in hi:
            assert r.severity == RecommendationSeverity.HIGH

    def test_recommendations_by_domain(self, assessment):
        identity_recs = assessment.recommendations_by_domain(SecurityDomain.IDENTITY)
        assert len(identity_recs) == 1
        assert identity_recs[0].rec_id == "r1"

    def test_resolve_recommendation(self, assessment):
        result = assessment.resolve_recommendation("r1")
        assert result is True
        assert assessment.open_recommendations() == [r for r in assessment.open_recommendations() if r.rec_id != "r1"]

    def test_resolve_nonexistent_returns_false(self, assessment):
        assert assessment.resolve_recommendation("nonexistent") is False

    def test_accept_risk(self, assessment):
        result = assessment.accept_risk("r6")
        assert result is True

    def test_cis_compliant_count_level1(self, assessment):
        # Only r5 is resolved and CIS Level 1
        count = assessment.cis_compliant_count(CisBenchmarkLevel.LEVEL_1)
        assert count == 1

    def test_cis_gap_count_level1(self, assessment):
        # r1, r2, r4 are Level 1 and open
        gap = assessment.cis_gap_count(CisBenchmarkLevel.LEVEL_1)
        assert gap == 3

    def test_cis_gap_count_level2(self, assessment):
        # r3, r6 are Level 2 and open
        gap = assessment.cis_gap_count(CisBenchmarkLevel.LEVEL_2)
        assert gap == 2

    def test_prioritised_roadmap_structure(self, assessment):
        roadmap = assessment.prioritised_roadmap_structure() if hasattr(assessment, 'prioritised_roadmap_structure') else assessment.prioritised_remediation_roadmap()
        assert len(roadmap) == 5
        assert roadmap[0]["priority"] == 1
        assert "score_gain" in roadmap[0]

    def test_prioritised_roadmap_high_first(self, assessment):
        roadmap = assessment.prioritised_remediation_roadmap()
        high_count = sum(1 for r in roadmap[:3] if r["severity"] == "high")
        assert high_count >= 2

    def test_estate_summary_structure(self, assessment):
        summary = assessment.estate_summary()
        assert "baseline_secure_score" in summary
        assert "current_secure_score" in summary
        assert "score_gap_to_target" in summary
        assert "total_recommendations" in summary

    def test_estate_summary_values(self, assessment):
        summary = assessment.estate_summary()
        assert summary["baseline_secure_score"] == 47.0
        assert summary["total_recommendations"] == 6
        assert summary["open_recommendations"] == 5

    def test_score_does_not_exceed_100(self):
        a = CloudEstateAssessment("a", "sub-1", baseline_secure_score=95.0, target_secure_score=100.0)
        a.add_recommendation(SecurityRecommendation("r1", "Fix", SecurityDomain.IDENTITY,
                                                    RecommendationSeverity.HIGH, 20.0, 0.0, 5,
                                                    RemediationStatus.RESOLVED))
        assert a.current_secure_score() <= 100.0
