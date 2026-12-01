"""Full validation of the CAVE-OT risk scoring formula (cave-ot-2).

Each test targets a specific term or interaction in the formula:

    base    = cvss * (0.7 + 0.3 * impact) * (0.5 + 0.5 * crit)
    impact  = min(1, (0.2*C + 0.3*I + 0.5*A) / 0.56)   # CIA known
              1.0                                         # CIA unknown
    exploit = epss * 0.75 + (0.75 if kev else 0)
    ids     = min(count * W[sev] / 30, 1) * 1.5          # sev ∈ {1,2} only
    score   = round(min(base + exploit + ids + anomaly, 10), 1)
"""

import math
import pytest
from contextual_risk import score_details, get_risk_tier, SEVERITY_WEIGHT, VERSION


# ---------------------------------------------------------------------------
# Helpers — compute expected values independently of the implementation
# ---------------------------------------------------------------------------

def _impact(c, i, a):
    return min(1.0, (0.2 * c + 0.3 * i + 0.5 * a) / 0.56)


def _base(cvss, crit, impact):
    return cvss * (0.7 + 0.3 * impact) * (0.5 + 0.5 * crit)


def _exploit(epss, kev):
    return epss * 0.75 + (0.75 if kev else 0.0)


def _ids(count, severity):
    if severity > 2:
        return 0.0
    return min(count * SEVERITY_WEIGHT[severity] / 30, 1.0) * 1.5


def _score(cvss, crit, epss=0.0, kev=False,
           cia=None, count=0, severity=3, anomaly=0.0):
    impact = _impact(*cia) if cia is not None else 1.0
    raw = _base(cvss, crit, impact) + _exploit(epss, kev) + _ids(count, severity) + anomaly
    return round(min(raw, 10.0), 1)


def sd(cvss, crit, epss=0.0, kev=False,
       cia=None, count=0, severity=3, anomaly=0.0):
    """Thin wrapper that calls score_details with the same signature style."""
    cve_id = "CVE-2020-0001"
    cve = {"cvss": cvss, "epss": epss, "kev": kev, "cve_id": cve_id}
    cia_lookup = {cve_id: cia} if cia is not None else {}
    return score_details(cve, crit, cia_lookup,
                         alert_count=count,
                         alert_severity=severity,
                         anomaly_score=anomaly)


# ===========================================================================
# 1. BASE TERM
# ===========================================================================

class TestBaseTerm:
    """base = cvss * (0.7 + 0.3 * impact) * (0.5 + 0.5 * crit)"""

    def test_base_zero_cvss_gives_zero_score(self):
        r = sd(cvss=0, crit=1.0, cia=(1, 1, 1))
        assert r["risk_score"] == 0.0

    def test_base_max_cvss_max_crit_known_cia(self):
        # impact of (1,1,1) → min(1, (0.2+0.3+0.5)/0.56) = min(1, 1/0.56) = 1.0
        expected = _score(10, 1.0, cia=(1, 1, 1))
        r = sd(cvss=10, crit=1.0, cia=(1, 1, 1))
        assert r["risk_score"] == pytest.approx(expected)
        assert r["contributions"]["base"] == pytest.approx(
            _base(10, 1.0, _impact(1, 1, 1)), rel=1e-3
        )

    def test_base_criticality_zero_halves_base(self):
        # crit=0 → factor (0.5+0) = 0.5; crit=1 → factor 1.0
        r_low = sd(cvss=8, crit=0.0, cia=(0.5, 0.5, 0.5))
        r_high = sd(cvss=8, crit=1.0, cia=(0.5, 0.5, 0.5))
        assert r_low["contributions"]["base"] == pytest.approx(
            r_high["contributions"]["base"] / 2.0, rel=1e-3
        )

    def test_base_no_cia_uses_impact_one(self):
        # Unknown CIA → impact=1 → (0.7+0.3*1)=1.0
        r_unknown = sd(cvss=6, crit=0.8)
        r_full_cia = sd(cvss=6, crit=0.8, cia=(1, 1, 1))
        # impact(1,1,1)=min(1,1/0.56)=1.0, same as unknown → bases must match
        assert r_unknown["contributions"]["base"] == pytest.approx(
            r_full_cia["contributions"]["base"], rel=1e-3
        )

    def test_base_cia_source_unknown_when_no_lookup(self):
        r = sd(cvss=5, crit=0.5)
        assert r["cia_source"] == "unknown"
        assert r["c_impact"] is None
        assert r["i_impact"] is None
        assert r["a_impact"] is None

    def test_base_cia_source_db_when_lookup_present(self):
        r = sd(cvss=5, crit=0.5, cia=(0.5, 0.5, 0.5))
        assert r["cia_source"] == "db"


# ===========================================================================
# 2. CIA / IMPACT SUB-FORMULA
# ===========================================================================

class TestCIAImpact:
    """impact = min(1, (0.2*C + 0.3*I + 0.5*A) / 0.56)"""

    # Weights: A dominates (0.5), then I (0.3), then C (0.2)
    def test_availability_dominates(self):
        r_a = sd(cvss=8, crit=1.0, cia=(0, 0, 1))   # A=1, rest 0
        r_c = sd(cvss=8, crit=1.0, cia=(1, 0, 0))   # C=1, rest 0
        assert r_a["contributions"]["base"] > r_c["contributions"]["base"]

    def test_integrity_greater_than_confidentiality(self):
        r_i = sd(cvss=8, crit=1.0, cia=(0, 1, 0))
        r_c = sd(cvss=8, crit=1.0, cia=(1, 0, 0))
        assert r_i["contributions"]["base"] > r_c["contributions"]["base"]

    def test_impact_saturates_at_one(self):
        # (0.2*1 + 0.3*1 + 0.5*1) / 0.56 > 1 → clamped to 1
        r = sd(cvss=10, crit=1.0, cia=(1, 1, 1))
        expected_base = _base(10, 1.0, 1.0)  # impact=1 after clamp
        assert r["contributions"]["base"] == pytest.approx(expected_base, rel=1e-3)

    def test_all_zero_cia_gives_minimum_base(self):
        # impact(0,0,0) = 0/0.56 = 0 → factor (0.7+0)=0.7
        r = sd(cvss=10, crit=1.0, cia=(0, 0, 0))
        expected_base = _base(10, 1.0, 0.0)
        assert r["contributions"]["base"] == pytest.approx(expected_base, rel=1e-3)

    def test_cia_values_stored_correctly(self):
        r = sd(cvss=5, crit=0.5, cia=(0.3, 0.6, 0.9))
        assert r["c_impact"] == pytest.approx(0.3)
        assert r["i_impact"] == pytest.approx(0.6)
        assert r["a_impact"] == pytest.approx(0.9)

    def test_impact_exact_formula_midpoint(self):
        c, i, a = 0.4, 0.5, 0.3
        expected_impact = min(1.0, (0.2 * c + 0.3 * i + 0.5 * a) / 0.56)
        expected_base = _base(8, 0.7, expected_impact)
        r = sd(cvss=8, crit=0.7, cia=(c, i, a))
        assert r["contributions"]["base"] == pytest.approx(expected_base, rel=1e-3)


# ===========================================================================
# 3. EXPLOIT TERM
# ===========================================================================

class TestExploitTerm:
    """exploit = epss * 0.75 + (0.75 if kev else 0)"""

    def test_no_exploit_signals_zero_exploitation(self):
        r = sd(cvss=5, crit=0.5, epss=0.0, kev=False)
        assert r["contributions"]["exploitation"] == 0.0

    def test_epss_coefficient_is_0_75(self):
        r = sd(cvss=5, crit=0.5, epss=1.0, kev=False)
        assert r["contributions"]["exploitation"] == pytest.approx(0.75)

    def test_kev_adds_exactly_0_75(self):
        r_no_kev = sd(cvss=5, crit=0.5, epss=0.0, kev=False)
        r_kev    = sd(cvss=5, crit=0.5, epss=0.0, kev=True)
        diff = r_kev["contributions"]["exploitation"] - r_no_kev["contributions"]["exploitation"]
        assert diff == pytest.approx(0.75)

    def test_epss_and_kev_are_additive(self):
        r = sd(cvss=5, crit=0.5, epss=0.4, kev=True)
        assert r["contributions"]["exploitation"] == pytest.approx(0.4 * 0.75 + 0.75, rel=1e-6)

    def test_max_exploit_contribution(self):
        # epss=1 + kev → 0.75 + 0.75 = 1.5
        r = sd(cvss=0, crit=0.0, epss=1.0, kev=True)
        assert r["contributions"]["exploitation"] == pytest.approx(1.5)

    def test_epss_partial_value(self):
        r = sd(cvss=4, crit=0.6, epss=0.5, kev=False)
        assert r["contributions"]["exploitation"] == pytest.approx(0.375, rel=1e-4)

    def test_kev_false_int_zero_treated_as_false(self):
        r_bool  = sd(cvss=5, crit=0.5, epss=0.2, kev=False)
        cve = {"cvss": 5, "epss": 0.2, "kev": 0, "cve_id": "CVE-2020-0001"}
        r_int = score_details(cve, 0.5, {})
        assert r_bool["contributions"]["exploitation"] == r_int["contributions"]["exploitation"]

    def test_kev_true_int_one_treated_as_true(self):
        r_bool = sd(cvss=5, crit=0.5, epss=0.2, kev=True)
        cve = {"cvss": 5, "epss": 0.2, "kev": 1, "cve_id": "CVE-2020-0001"}
        r_int  = score_details(cve, 0.5, {})
        assert r_bool["contributions"]["exploitation"] == r_int["contributions"]["exploitation"]


# ===========================================================================
# 4. IDS EVIDENCE TERM
# ===========================================================================

class TestIDSTerm:
    """ids = min(count * W[sev] / 30, 1) * 1.5   (only for severity 1 or 2)"""

    def test_severity_3_produces_zero_ids(self):
        r = sd(cvss=5, crit=0.5, count=10000, severity=3)
        assert r["contributions"]["ids"] == 0.0

    def test_severity_1_weight_is_1_0(self):
        # W[1]=1.0 → 30 alerts → min(30*1/30,1)*1.5 = 1.5
        r = sd(cvss=5, crit=0.5, count=30, severity=1)
        assert r["contributions"]["ids"] == pytest.approx(1.5)

    def test_severity_2_weight_is_0_6(self):
        # W[2]=0.6 → 50 alerts → min(50*0.6/30,1)*1.5 = min(1,1)*1.5=1.5
        r = sd(cvss=5, crit=0.5, count=50, severity=2)
        assert r["contributions"]["ids"] == pytest.approx(1.5)

    def test_ids_linearly_scales_below_saturation(self):
        # 15 alerts, sev=1 → min(15/30,1)*1.5 = 0.5*1.5 = 0.75
        r = sd(cvss=5, crit=0.5, count=15, severity=1)
        assert r["contributions"]["ids"] == pytest.approx(0.75, rel=1e-4)

    def test_ids_saturates_at_1_5_for_massive_count(self):
        r = sd(cvss=5, crit=0.5, count=10_000_000, severity=1)
        assert r["contributions"]["ids"] == pytest.approx(1.5)

    def test_ids_zero_count_zero_contribution(self):
        r = sd(cvss=5, crit=0.5, count=0, severity=1)
        assert r["contributions"]["ids"] == 0.0

    def test_severity_2_partial_saturation(self):
        # 25 alerts, W[2]=0.6 → 25*0.6/30 = 0.5 → 0.5*1.5=0.75
        r = sd(cvss=5, crit=0.5, count=25, severity=2)
        assert r["contributions"]["ids"] == pytest.approx(0.75, rel=1e-4)

    def test_invalid_severity_raises(self):
        with pytest.raises(ValueError, match="alert_severity"):
            sd(cvss=5, crit=0.5, count=10, severity=4)


# ===========================================================================
# 5. ANOMALY TERM
# ===========================================================================

class TestAnomalyTerm:
    """anomaly is added directly; bounded [0, 1] by validation"""

    def test_zero_anomaly_no_contribution(self):
        r = sd(cvss=5, crit=0.5, anomaly=0.0)
        assert r["contributions"]["confirmed_anomaly"] == 0.0

    def test_anomaly_adds_directly_to_score(self):
        base_score = sd(cvss=4, crit=0.5)["risk_score"]
        r = sd(cvss=4, crit=0.5, anomaly=1.0)
        # anomaly=1 should increase score by ~1 (may be slightly less near cap)
        assert r["risk_score"] >= base_score
        assert r["contributions"]["confirmed_anomaly"] == 1.0

    def test_anomaly_stored_in_contributions(self):
        r = sd(cvss=3, crit=0.3, anomaly=0.7)
        assert r["contributions"]["confirmed_anomaly"] == pytest.approx(0.7)

    def test_anomaly_out_of_range_raises(self):
        with pytest.raises((ValueError, Exception)):
            sd(cvss=5, crit=0.5, anomaly=1.1)


# ===========================================================================
# 6. SCORE ASSEMBLY — cap, rounding, additivity
# ===========================================================================

class TestScoreAssembly:
    """score = round(min(base + exploit + ids + anomaly, 10), 1)"""

    def test_all_terms_sum_correctly(self):
        cvss, crit, epss = 6.0, 0.7, 0.3
        cia = (0.4, 0.6, 0.8)
        count, severity, anomaly = 20, 1, 0.5

        expected = _score(cvss, crit, epss=epss, kev=False,
                          cia=cia, count=count, severity=severity, anomaly=anomaly)
        r = sd(cvss=cvss, crit=crit, epss=epss, kev=False,
               cia=cia, count=count, severity=severity, anomaly=anomaly)
        assert r["risk_score"] == pytest.approx(expected)

    def test_score_capped_at_10(self):
        # Max everything: cvss=10, crit=1, epss=1, kev, sev1+10000 alerts, anomaly=1
        r = sd(cvss=10, crit=1.0, epss=1.0, kev=True,
               cia=(1, 1, 1), count=10000, severity=1, anomaly=1.0)
        assert r["risk_score"] == 10.0

    def test_score_rounded_to_one_decimal(self):
        r = sd(cvss=7, crit=0.73, epss=0.123, kev=False)
        assert r["risk_score"] == round(r["risk_score"], 1)
        assert isinstance(r["risk_score"], float)

    def test_contributions_sum_matches_final_score(self):
        r = sd(cvss=5, crit=0.6, epss=0.4, kev=False,
               cia=(0.3, 0.5, 0.7), count=20, severity=2, anomaly=0.3)
        contrib_sum = (r["contributions"]["base"] +
                       r["contributions"]["exploitation"] +
                       r["contributions"]["ids"] +
                       r["contributions"]["confirmed_anomaly"])
        # round(min(sum, 10), 1) == risk_score
        assert r["risk_score"] == round(min(contrib_sum, 10.0), 1)

    def test_version_tag_is_cave_ot_2(self):
        r = sd(cvss=5, crit=0.5)
        assert r["score_version"] == "cave-ot-2"
        assert r["score_version"] == VERSION


# ===========================================================================
# 7. TIER THRESHOLDS
# ===========================================================================

class TestTierThresholds:
    """CRITICAL ≥8, HIGH ≥6, MEDIUM ≥4, LOW <4"""

    @pytest.mark.parametrize("score,expected_tier", [
        (10.0, "CRITICAL"),
        (8.0,  "CRITICAL"),
        (7.9,  "HIGH"),
        (6.0,  "HIGH"),
        (5.9,  "MEDIUM"),
        (4.0,  "MEDIUM"),
        (3.9,  "LOW"),
        (0.0,  "LOW"),
    ])
    def test_tier_boundaries(self, score, expected_tier):
        assert get_risk_tier(score) == expected_tier

    def test_tier_in_score_details_matches_get_risk_tier(self):
        r = sd(cvss=9, crit=1.0, epss=0.9, kev=True)
        assert r["risk_tier"] == get_risk_tier(r["risk_score"])

    def test_tier_invalid_score_raises(self):
        with pytest.raises((ValueError, Exception)):
            get_risk_tier(11.0)
        with pytest.raises((ValueError, Exception)):
            get_risk_tier(-1.0)


# ===========================================================================
# 8. INTERACTION EFFECTS
# ===========================================================================

class TestInteractions:
    """Verify that each term is truly independent and correctly additive."""

    def test_ids_does_not_affect_base(self):
        r_no_ids = sd(cvss=7, crit=0.9)
        r_ids    = sd(cvss=7, crit=0.9, count=30, severity=1)
        assert r_no_ids["contributions"]["base"] == pytest.approx(
            r_ids["contributions"]["base"], rel=1e-6
        )

    def test_kev_does_not_change_base_or_ids(self):
        r_no_kev = sd(cvss=7, crit=0.8, count=15, severity=1)
        r_kev    = sd(cvss=7, crit=0.8, count=15, severity=1, kev=True)
        assert r_no_kev["contributions"]["base"] == pytest.approx(
            r_kev["contributions"]["base"], rel=1e-6
        )
        assert r_no_kev["contributions"]["ids"] == pytest.approx(
            r_kev["contributions"]["ids"], rel=1e-6
        )

    def test_anomaly_does_not_change_base_or_ids(self):
        r0 = sd(cvss=6, crit=0.7, count=10, severity=1)
        r1 = sd(cvss=6, crit=0.7, count=10, severity=1, anomaly=0.8)
        assert r0["contributions"]["base"] == pytest.approx(
            r1["contributions"]["base"], rel=1e-6
        )
        assert r0["contributions"]["ids"] == pytest.approx(
            r1["contributions"]["ids"], rel=1e-6
        )

    def test_higher_criticality_always_raises_score(self):
        r_low  = sd(cvss=7, crit=0.2)
        r_high = sd(cvss=7, crit=0.9)
        assert r_high["risk_score"] > r_low["risk_score"]

    def test_higher_cvss_always_raises_score(self):
        r_low  = sd(cvss=4, crit=0.6)
        r_high = sd(cvss=9, crit=0.6)
        assert r_high["risk_score"] > r_low["risk_score"]

    def test_kev_plus_high_epss_is_critical(self):
        # Even moderate CVSS with high EPSS + KEV should push toward CRITICAL
        r = sd(cvss=6, crit=0.8, epss=1.0, kev=True)
        assert r["risk_tier"] in ("CRITICAL", "HIGH")


# ===========================================================================
# 9. EDGE CASES & VALIDATION GUARD-RAILS
# ===========================================================================

class TestEdgeCases:

    @pytest.mark.parametrize("bad_cvss", [-0.1, 10.1, float("nan"), float("inf"), None, True])
    def test_invalid_cvss_rejected(self, bad_cvss):
        with pytest.raises((ValueError, TypeError, Exception)):
            sd(cvss=bad_cvss, crit=0.5)

    @pytest.mark.parametrize("bad_crit", [-0.01, 1.01, float("nan")])
    def test_invalid_criticality_rejected(self, bad_crit):
        with pytest.raises((ValueError, Exception)):
            sd(cvss=5, crit=bad_crit)

    @pytest.mark.parametrize("bad_epss", [-0.01, 1.01, float("nan")])
    def test_invalid_epss_rejected(self, bad_epss):
        with pytest.raises((ValueError, Exception)):
            cve = {"cvss": 5, "epss": bad_epss, "kev": False}
            score_details(cve, 0.5, {})

    def test_missing_cvss_defaults_to_zero(self):
        r = score_details({"cve_id": "CVE-2020-0001"}, 0.5, {})
        assert r["risk_score"] == 0.0

    def test_missing_epss_defaults_to_zero(self):
        r1 = score_details({"cvss": 6, "cve_id": "CVE-2020-0001"}, 0.5, {})
        r2 = score_details({"cvss": 6, "epss": 0, "cve_id": "CVE-2020-0001"}, 0.5, {})
        assert r1["contributions"]["exploitation"] == r2["contributions"]["exploitation"]

    def test_boundary_cvss_zero_and_ten(self):
        r0  = sd(cvss=0,  crit=1.0)
        r10 = sd(cvss=10, crit=1.0)
        assert r0["risk_score"] == 0.0
        assert r10["risk_score"] <= 10.0

    def test_boundary_crit_zero_and_one(self):
        r0 = sd(cvss=8, crit=0.0)
        r1 = sd(cvss=8, crit=1.0)
        # crit=0 → half the base of crit=1
        assert r1["contributions"]["base"] == pytest.approx(
            r0["contributions"]["base"] * 2.0, rel=1e-3
        )

    def test_cia_wrong_length_raises(self):
        with pytest.raises((ValueError, Exception)):
            cve = {"cvss": 5, "cve_id": "CVE-2020-0001"}
            score_details(cve, 0.5, {"CVE-2020-0001": (0.5, 0.5)})  # only 2 values

    def test_kev_invalid_value_raises(self):
        with pytest.raises(ValueError, match="kev"):
            cve = {"cvss": 5, "kev": "yes"}
            score_details(cve, 0.5, {})
