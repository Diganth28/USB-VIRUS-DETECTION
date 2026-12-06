from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone

from engine.config_loader import RiskConfig, load_risk_config
from engine.models import (
    ActionDecision,
    BaselineSnapshot,
    DeviceContext,
    HostContext,
    InspectionSummary,
    RiskDecision,
    SignalContribution,
    TransferContext,
    UserContext,
)


def _is_placeholder_serial(serial: str) -> bool:
    cleaned = serial.strip().upper()
    if not cleaned:
        return True
    if cleaned in {"UNKNOWN", "NONE", "N/A", "DEFAULT"}:
        return True
    if len(set(cleaned)) == 1 and cleaned[0] in {"0", "F", "X"}:
        return True
    return False


def _is_within_hours(hour: int, start: int, end: int) -> bool:
    if start <= end:
        return start <= hour < end
    return hour >= start or hour < end


def evaluate_risk(
    device: DeviceContext,
    user: UserContext,
    host: HostContext,
    transfer: TransferContext,
    baseline: BaselineSnapshot | None = None,
    inspection: InspectionSummary | None = None,
    has_active_approval: bool = False,
    config: RiskConfig | None = None,
    timestamp_utc: str | None = None,
) -> RiskDecision:
    """Compute a context-aware USB risk score with full signal attribution."""
    cfg = config or load_risk_config()
    weights = cfg.weights
    thresholds = cfg.thresholds
    trust_cfg = cfg.device_trust
    base_cfg = cfg.baseline
    insp_cfg = cfg.inspection

    contributions: list[SignalContribution] = []

    # --- 1. Device Fingerprint Signals ---
    if not device.is_trusted:
        w = int(weights["device_unknown"])
        contributions.append(
            SignalContribution(
                signal="device_unknown",
                category="device",
                contribution=w,
                detail=f"Device {device.fingerprint} is not in the trusted device list",
            )
        )
    else:
        if device.trusted_days < int(trust_cfg["new_trust_max_days"]):
            w = int(weights["device_trusted_new"])
            contributions.append(
                SignalContribution(
                    signal="device_trusted_new",
                    category="device",
                    contribution=w,
                    detail=f"Device trusted for only {device.trusted_days} day(s)",
                )
            )
        elif device.trusted_days >= int(trust_cfg["established_trust_min_days"]):
            w = int(weights["device_trusted_established"])
            contributions.append(
                SignalContribution(
                    signal="device_trusted_established",
                    category="device",
                    contribution=w,
                    detail=f"Device trusted for {device.trusted_days} day(s)",
                )
            )

    if _is_placeholder_serial(device.serial_number):
        w = int(weights["device_missing_serial"])
        contributions.append(
            SignalContribution(
                signal="device_missing_serial",
                category="device",
                contribution=w,
                detail=f"Missing or placeholder serial '{device.serial_number}'",
            )
        )

    if device.class_anomaly:
        w = int(weights["device_class_anomaly"])
        contributions.append(
            SignalContribution(
                signal="device_class_anomaly",
                category="device",
                contribution=w,
                detail=f"Device class anomaly detected for class '{device.device_class}'",
            )
        )

    # --- 2. User Context Signals ---
    role_weights: dict[str, int] = weights["user_role"]
    role_w = int(role_weights.get(user.role, role_weights["standard"]))
    contributions.append(
        SignalContribution(
            signal="user_role_risk",
            category="user",
            contribution=role_w,
            detail=f"User role '{user.role}' baseline risk weight",
        )
    )

    sens_weights: dict[str, int] = weights["file_sensitivity"]
    sens_w = int(sens_weights.get(user.file_sensitivity, sens_weights["internal"]))
    if sens_w != 0:
        contributions.append(
            SignalContribution(
                signal="file_access_sensitivity",
                category="user",
                contribution=sens_w,
                detail=f"Accessing '{user.file_sensitivity}' sensitivity files",
            )
        )

    hours_start = (
        baseline.normal_hours_start if baseline is not None else int(base_cfg["normal_hours_start"])
    )
    hours_end = (
        baseline.normal_hours_end if baseline is not None else int(base_cfg["normal_hours_end"])
    )
    if _is_within_hours(user.event_hour, hours_start, hours_end):
        w = int(weights["normal_hours_credit"])
        contributions.append(
            SignalContribution(
                signal="normal_hours_credit",
                category="user",
                contribution=w,
                detail=f"Event hour {user.event_hour:02d}:00 within normal window {hours_start:02d}:00-{hours_end:02d}:00",
            )
        )
    else:
        w = int(weights["off_hours_activity"])
        contributions.append(
            SignalContribution(
                signal="off_hours_activity",
                category="user",
                contribution=w,
                detail=f"Event hour {user.event_hour:02d}:00 outside normal window {hours_start:02d}:00-{hours_end:02d}:00",
            )
        )

    # --- 3. Host Context Signals ---
    if not host.on_managed_network:
        w = int(weights["unmanaged_network"])
        contributions.append(
            SignalContribution(
                signal="unmanaged_network",
                category="host",
                contribution=w,
                detail=f"Host {host.host_id} is off the managed corporate network",
            )
        )

    if not host.antivirus_active:
        w = int(weights["antivirus_inactive"])
        contributions.append(
            SignalContribution(
                signal="antivirus_inactive",
                category="host",
                contribution=w,
                detail=f"Endpoint antivirus/EDR is inactive on {host.host_id}",
            )
        )

    if host.recent_security_events >= 3:
        w = int(weights["recent_security_events_high"])
        contributions.append(
            SignalContribution(
                signal="recent_security_events",
                category="host",
                contribution=w,
                detail=f"{host.recent_security_events} recent host security events (>= 3)",
            )
        )
    elif host.recent_security_events >= 1:
        w = int(weights["recent_security_events_low"])
        contributions.append(
            SignalContribution(
                signal="recent_security_events",
                category="host",
                contribution=w,
                detail=f"{host.recent_security_events} recent host security event(s)",
            )
        )

    # --- 4. Transfer & Adaptive Baseline Deviation Signals ---
    risky_exts = {ext.lower() for ext in insp_cfg["risky_extensions"]}
    matched_risky = sorted(
        {
            ext.lower() if ext.startswith(".") else f".{ext.lower()}"
            for ext in transfer.file_types
            if (ext.lower() if ext.startswith(".") else f".{ext.lower()}") in risky_exts
        }
    )
    if matched_risky:
        w = int(weights["risky_file_types"])
        contributions.append(
            SignalContribution(
                signal="risky_file_types",
                category="transfer",
                contribution=w,
                detail=f"Transfer includes elevated-risk file type(s): {', '.join(matched_risky)}",
            )
        )

    cold_start_min = int(base_cfg["cold_start_min_samples"])
    if baseline is None or baseline.sample_count < cold_start_min:
        w = int(weights["baseline_cold_start"])
        samples = 0 if baseline is None else baseline.sample_count
        contributions.append(
            SignalContribution(
                signal="baseline_cold_start",
                category="baseline",
                contribution=w,
                detail=f"User baseline has {samples} sample(s) (< {cold_start_min} minimum)",
            )
        )

    ref_files = max(1.0, baseline.avg_file_count if baseline else 5.0)
    ref_mb = max(1.0, baseline.avg_transfer_mb if baseline else 10.0)
    ref_rate = max(1.0, baseline.avg_copy_rate_mb_per_min if baseline else 5.0)

    if transfer.file_count > ref_files * float(base_cfg["file_count_high_multiplier"]):
        w = int(weights["high_file_count_high"])
        contributions.append(
            SignalContribution(
                signal="high_file_count",
                category="baseline",
                contribution=w,
                detail=f"File count {transfer.file_count} exceeds {base_cfg['file_count_high_multiplier']}x baseline ({ref_files:.1f})",
            )
        )
    elif transfer.file_count > ref_files * float(base_cfg["file_count_warn_multiplier"]):
        w = int(weights["high_file_count_warn"])
        contributions.append(
            SignalContribution(
                signal="high_file_count",
                category="baseline",
                contribution=w,
                detail=f"File count {transfer.file_count} exceeds {base_cfg['file_count_warn_multiplier']}x baseline ({ref_files:.1f})",
            )
        )

    if transfer.total_size_mb > ref_mb * float(base_cfg["size_high_multiplier"]):
        w = int(weights["high_transfer_size_high"])
        contributions.append(
            SignalContribution(
                signal="high_transfer_size",
                category="baseline",
                contribution=w,
                detail=f"Transfer size {transfer.total_size_mb:.1f} MB exceeds {base_cfg['size_high_multiplier']}x baseline ({ref_mb:.1f} MB)",
            )
        )
    elif transfer.total_size_mb > ref_mb * float(base_cfg["size_warn_multiplier"]):
        w = int(weights["high_transfer_size_warn"])
        contributions.append(
            SignalContribution(
                signal="high_transfer_size",
                category="baseline",
                contribution=w,
                detail=f"Transfer size {transfer.total_size_mb:.1f} MB exceeds {base_cfg['size_warn_multiplier']}x baseline ({ref_mb:.1f} MB)",
            )
        )

    if transfer.copy_rate_mb_per_min > ref_rate * float(base_cfg["rate_high_multiplier"]):
        w = int(weights["high_copy_rate_high"])
        contributions.append(
            SignalContribution(
                signal="high_copy_rate",
                category="baseline",
                contribution=w,
                detail=f"Copy rate {transfer.copy_rate_mb_per_min:.1f} MB/min exceeds {base_cfg['rate_high_multiplier']}x baseline ({ref_rate:.1f})",
            )
        )
    elif transfer.copy_rate_mb_per_min > ref_rate * float(base_cfg["rate_warn_multiplier"]):
        w = int(weights["high_copy_rate_warn"])
        contributions.append(
            SignalContribution(
                signal="high_copy_rate",
                category="baseline",
                contribution=w,
                detail=f"Copy rate {transfer.copy_rate_mb_per_min:.1f} MB/min exceeds {base_cfg['rate_warn_multiplier']}x baseline ({ref_rate:.1f})",
            )
        )

    # --- 5. Score Aggregation & Decision Rules ---
    raw_score = sum(c.contribution for c in contributions)
    final_score = max(thresholds["min_score"], min(thresholds["max_score"], raw_score))

    hard_override_reason: str | None = None
    approved_override_applied = False

    if inspection is not None and not inspection.passed:
        hard_override_reason = "; ".join(inspection.failure_reasons) or "Pre-write inspection failed"
        contributions.append(
            SignalContribution(
                signal="content_inspection_failed",
                category="inspection",
                contribution=max(0, thresholds["max_score"] - final_score),
                detail=hard_override_reason,
            )
        )
        final_score = thresholds["max_score"]
        decision = ActionDecision.BLOCK
    elif final_score >= thresholds["high_threshold"]:
        decision = ActionDecision.BLOCK
    elif final_score >= thresholds["low_threshold"]:
        if has_active_approval:
            decision = ActionDecision.ALLOW_WITH_MONITORING
            approved_override_applied = True
        else:
            decision = ActionDecision.REQUIRE_APPROVAL
    elif final_score > thresholds["allow_max"]:
        decision = ActionDecision.ALLOW_WITH_MONITORING
    else:
        decision = ActionDecision.ALLOW

    ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
    input_summary: dict[str, object] = {
        "device": asdict(device),
        "user": asdict(user),
        "host": asdict(host),
        "transfer": {
            "file_types": list(transfer.file_types),
            "file_count": transfer.file_count,
            "total_size_mb": transfer.total_size_mb,
            "copy_rate_mb_per_min": transfer.copy_rate_mb_per_min,
        },
        "baseline_version": baseline.version if baseline else None,
        "has_active_approval": has_active_approval,
    }

    return RiskDecision(
        decision=decision,
        raw_score=raw_score,
        final_score=final_score,
        thresholds_in_force=thresholds,
        contributions=tuple(contributions),
        hard_override_reason=hard_override_reason,
        approved_override_applied=approved_override_applied,
        timestamp_utc=ts,
        input_summary=input_summary,
    )
