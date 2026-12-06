from __future__ import annotations

from dataclasses import replace

import pytest

from engine.config_loader import load_risk_config
from engine.models import (
    ActionDecision,
    BaselineSnapshot,
    DeviceContext,
    FileInspectionFinding,
    HostContext,
    InspectionSummary,
    TransferContext,
    UserContext,
)
from engine.scorer import evaluate_risk


def _clean_baseline(user_id: str = "alice") -> BaselineSnapshot:
    return BaselineSnapshot(
        user_id=user_id,
        version=2,
        sample_count=10,
        avg_file_count=5.0,
        avg_transfer_mb=20.0,
        avg_copy_rate_mb_per_min=10.0,
        normal_hours_start=8,
        normal_hours_end=19,
    )


def _trusted_device() -> DeviceContext:
    return DeviceContext(
        vendor_id="0x0951",
        product_id="0x1666",
        serial_number="ENG-9021",
        device_class="Mass Storage",
        is_trusted=True,
        trusted_days=45,
        class_anomaly=False,
    )


def _normal_user() -> UserContext:
    return UserContext(
        user_id="alice",
        role="standard",
        file_sensitivity="internal",
        event_hour=11,
    )


def _healthy_host() -> HostContext:
    return HostContext(
        host_id="wkst-01",
        on_managed_network=True,
        recent_security_events=0,
        antivirus_active=True,
    )


def _small_transfer() -> TransferContext:
    return TransferContext(
        file_types=(".pdf", ".txt"),
        file_count=2,
        total_size_mb=4.0,
        copy_rate_mb_per_min=5.0,
    )


def _contrib_map(decision) -> dict[str, int]:
    return {c.signal: c.contribution for c in decision.contributions}


def test_config_loads_single_source_of_truth():
    cfg = load_risk_config()
    assert cfg.thresholds["allow_max"] == 15
    assert cfg.thresholds["low_threshold"] == 35
    assert cfg.thresholds["high_threshold"] == 70


def test_trusted_established_device_normal_hours_allows_and_clamps_to_zero():
    # trusted_established (-10) + standard (+4) + internal (+5) + normal_hours (-5) = -6 -> clamped 0
    res = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    assert res.raw_score == -6
    assert res.final_score == 0
    assert res.decision == ActionDecision.ALLOW
    contribs = _contrib_map(res)
    assert contribs["device_trusted_established"] == -10
    assert contribs["normal_hours_credit"] == -5


def test_device_signals_unknown_new_missing_serial_and_class_anomaly():
    # Unknown + missing serial + class anomaly
    dev = DeviceContext(
        vendor_id="0x1337",
        product_id="0xBAD0",
        serial_number="00000000",
        device_class="HID Keyboard",
        is_trusted=False,
        trusted_days=0,
        class_anomaly=True,
    )
    res = evaluate_risk(
        device=dev,
        user=_normal_user(),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    contribs = _contrib_map(res)
    assert contribs["device_unknown"] == 22
    assert contribs["device_missing_serial"] == 10
    assert contribs["device_class_anomaly"] == 35

    # Trusted < 7 days
    new_trusted = replace(_trusted_device(), trusted_days=3)
    res_new = evaluate_risk(
        device=new_trusted,
        user=_normal_user(),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    assert _contrib_map(res_new)["device_trusted_new"] == 6


@pytest.mark.parametrize(
    ("role", "expected_w"),
    [("standard", 4), ("privileged", 8), ("executive", 10), ("contractor", 12)],
)
def test_user_role_weights(role, expected_w):
    user = replace(_normal_user(), role=role)
    res = evaluate_risk(
        device=_trusted_device(),
        user=user,
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    assert _contrib_map(res)["user_role_risk"] == expected_w


@pytest.mark.parametrize(
    ("sensitivity", "expected_w"),
    [("public", 0), ("internal", 5), ("confidential", 14), ("restricted", 22)],
)
def test_file_sensitivity_weights(sensitivity, expected_w):
    user = replace(_normal_user(), file_sensitivity=sensitivity)
    res = evaluate_risk(
        device=_trusted_device(),
        user=user,
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    contribs = _contrib_map(res)
    if expected_w == 0:
        assert "file_access_sensitivity" not in contribs
    else:
        assert contribs["file_access_sensitivity"] == expected_w


def test_off_hours_signal():
    user = replace(_normal_user(), event_hour=23)
    res = evaluate_risk(
        device=_trusted_device(),
        user=user,
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    assert _contrib_map(res)["off_hours_activity"] == 12


def test_host_context_signals():
    host = HostContext(
        host_id="wkst-02",
        on_managed_network=False,
        recent_security_events=2,
        antivirus_active=False,
    )
    res = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=host,
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    contribs = _contrib_map(res)
    assert contribs["unmanaged_network"] == 12
    assert contribs["antivirus_inactive"] == 15
    assert contribs["recent_security_events"] == 8

    host_high = replace(host, recent_security_events=4)
    res_high = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=host_high,
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    assert _contrib_map(res_high)["recent_security_events"] == 18


def test_transfer_and_baseline_deviation_signals():
    # Cold start
    cold_base = replace(_clean_baseline(), sample_count=1)
    res_cold = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=cold_base,
    )
    assert _contrib_map(res_cold)["baseline_cold_start"] == 6

    # Warn multipliers (>2x) + risky file types
    warn_transfer = TransferContext(
        file_types=(".zip", ".txt"),
        file_count=12,           # > 2 * 5
        total_size_mb=45.0,      # > 2 * 20
        copy_rate_mb_per_min=25.0,  # > 2 * 10
    )
    res_warn = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=_healthy_host(),
        transfer=warn_transfer,
        baseline=_clean_baseline(),
    )
    contribs_warn = _contrib_map(res_warn)
    assert contribs_warn["risky_file_types"] == 10
    assert contribs_warn["high_file_count"] == 8
    assert contribs_warn["high_transfer_size"] == 10
    assert contribs_warn["high_copy_rate"] == 8

    # High multipliers (>5x files/size, >4x rate)
    high_transfer = TransferContext(
        file_types=(".exe",),
        file_count=30,           # > 5 * 5
        total_size_mb=120.0,     # > 5 * 20
        copy_rate_mb_per_min=50.0,  # > 4 * 10
    )
    res_high = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=_healthy_host(),
        transfer=high_transfer,
        baseline=_clean_baseline(),
    )
    contribs_high = _contrib_map(res_high)
    assert contribs_high["high_file_count"] == 15
    assert contribs_high["high_transfer_size"] == 18
    assert contribs_high["high_copy_rate"] == 14


def test_threshold_boundaries_exact():
    # Score == 15 -> ALLOW
    # trusted_mid (10d -> 0 dev trust) + standard (+4) + internal (+5) + normal (-5) + risky (+10) + recent_low (+8)?
    # Let's construct exact scores cleanly:
    # Base: trusted_mid (15d -> 0) + standard (+4) + public (0) + normal_hours (-5) = -1;
    # Wait: trusted_established (-10) + contractor (+12) + restricted (+22) + normal (-5) = 19 -> ALLOW_WITH_MONITORING
    dev_mid = replace(_trusted_device(), trusted_days=15)  # 0 device trust weight
    # dev_mid (0) + contractor (+12) + internal (+5) + normal (-5) = 12 -> ALLOW (<=15)
    r12 = evaluate_risk(
        device=dev_mid,
        user=replace(_normal_user(), role="contractor", file_sensitivity="internal"),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    assert r12.final_score == 12
    assert r12.decision == ActionDecision.ALLOW

    # dev_mid (0) + executive (+10) + internal (+5) + off_hours (+12) = 27 -> ALLOW_WITH_MONITORING (16..34)
    r27 = evaluate_risk(
        device=dev_mid,
        user=replace(_normal_user(), role="executive", file_sensitivity="internal", event_hour=22),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
    )
    assert r27.final_score == 27
    assert r27.decision == ActionDecision.ALLOW_WITH_MONITORING

    # Boundary 35 -> REQUIRE_APPROVAL (low_threshold == 35)
    # dev_mid (0) + standard (+4) + internal (+5) + off_hours (+12) + unmanaged (+12)? = 33
    # Let's hit exact 35: dev_mid (0) + contractor (+12) + internal (+5) + off_hours (+12) + cold_start (+6) = 35
    r35 = evaluate_risk(
        device=dev_mid,
        user=replace(_normal_user(), role="contractor", file_sensitivity="internal", event_hour=22),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=replace(_clean_baseline(), sample_count=0),
    )
    assert r35.final_score == 35
    assert r35.decision == ActionDecision.REQUIRE_APPROVAL

    # Boundary 70 -> BLOCK (high_threshold == 70)
    # unknown (+22) + contractor (+12) + restricted (+22) + off_hours (+12) + recent_low (+8) + normal? no off_hours -> 76 >= 70
    # Let's also hit exact 70: unknown (+22) + standard (+4) + restricted (+22) + off_hours (+12) + risky (+10) = 70
    r70 = evaluate_risk(
        device=replace(_trusted_device(), is_trusted=False),
        user=replace(_normal_user(), role="standard", file_sensitivity="restricted", event_hour=22),
        host=_healthy_host(),
        transfer=replace(_small_transfer(), file_types=(".zip",)),
        baseline=_clean_baseline(),
    )
    assert r70.final_score == 70
    assert r70.decision == ActionDecision.BLOCK


def test_active_approval_upgrades_require_approval_to_allow_with_monitoring():
    # Score 35 normally -> REQUIRE_APPROVAL; with active approval -> ALLOW_WITH_MONITORING
    dev_mid = replace(_trusted_device(), trusted_days=15)
    res = evaluate_risk(
        device=dev_mid,
        user=replace(_normal_user(), role="contractor", file_sensitivity="internal", event_hour=22),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=replace(_clean_baseline(), sample_count=0),
        has_active_approval=True,
    )
    assert res.final_score == 35
    assert res.decision == ActionDecision.ALLOW_WITH_MONITORING
    assert res.approved_override_applied is True


def test_content_inspection_failure_forces_block_even_with_zero_context_score():
    failed_inspection = InspectionSummary(
        passed=False,
        findings=(
            FileInspectionFinding(
                filename="report.pdf",
                passed=False,
                reason="Magic bytes indicate PE executable (MZ) disguised as .pdf",
                detected_mime_or_type="application/x-dosexec",
                sha256="deadbeef",
                flags=("SPOOFED_EXTENSION",),
            ),
        ),
    )
    res = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
        inspection=failed_inspection,
        has_active_approval=True,
    )
    assert res.decision == ActionDecision.BLOCK
    assert res.final_score == 100
    assert res.hard_override_reason is not None
    assert "report.pdf" in res.hard_override_reason


def test_audit_dict_contains_all_patent_evidence_fields():
    res = evaluate_risk(
        device=_trusted_device(),
        user=_normal_user(),
        host=_healthy_host(),
        transfer=_small_transfer(),
        baseline=_clean_baseline(),
        timestamp_utc="2026-12-04T17:30:00+00:00",
    )
    audit = res.to_audit_dict()
    assert audit["timestamp_utc"] == "2026-12-04T17:30:00+00:00"
    assert audit["decision"] == "ALLOW"
    assert "thresholds_in_force" in audit
    assert isinstance(audit["contributions"], list)
    assert "inputs" in audit
