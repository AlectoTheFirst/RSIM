#!/usr/bin/env python3
"""Evaluate one trusted observation. Emit only stable operator actions."""
import json
import sys
import time


def decode(raw):
    def unique(fields):
        pairs = dict(fields)
        if len(pairs) != len(fields):
            raise ValueError()
        return pairs
    return json.loads(raw, object_pairs_hook=unique)


def check(row, now):
    numbers = ("observed", "last_activity_receipt", "last_denial_receipt", "cut", "next_expiry",
               "verified", "cut_ready", "outstanding", "free_events", "event_alert",
               "free_bytes", "byte_alert", "emergency_free", "emergency_required")
    switches = ("primary_current", "authority_current", "clock_trusted", "provider_ready", "exclusive",
                "durable", "zero_loss", "receiver_available", "reconciled", "test_event", "readiness")
    if set(row) != set(numbers + switches) or any(type(row[k]) is not bool for k in switches):
        raise ValueError()
    if any(type(row[k]) is not int or row[k] < 0 for k in numbers):
        raise ValueError()
    snapshot = row["observed"]
    if not (0 <= now - snapshot <= 30 and 0 < row["cut"] <= row["verified"] <= snapshot
            and 0 < row["last_activity_receipt"] <= snapshot and 0 < row["last_denial_receipt"] <= snapshot
            and min(row["event_alert"], row["byte_alert"], row["emergency_required"]) > 0):
        raise ValueError()
    hold = [k for k in switches[:6] if not row[k]]
    warnings = []
    breach = []
    if row["next_expiry"] <= now:
        hold.append("renewal_expired")
    elif row["next_expiry"] - now <= 30:
        warnings.append("confirm_renewal")
    if now - min(row["last_activity_receipt"], row["last_denial_receipt"]) >= 3600:
        hold.append("receipt_overdue")
    if not row["receiver_available"]:
        (hold if row["zero_loss"] else warnings).append("receiver_unavailable")
    if row["free_events"] <= row["outstanding"] or row["free_bytes"] == 0:
        hold.append("reserve_completions")
    if row["free_events"] - row["outstanding"] <= row["event_alert"] or row["free_bytes"] <= row["byte_alert"]:
        warnings.append("audit_backlog")
    if not row["readiness"]:
        hold.append("verify_restart")
    if not row["reconciled"]:
        warnings.append("reconcile_receipts")
    if not row["test_event"]:
        hold.append("durability_unconfirmed")
    if now - row["cut"] >= 6300:
        warnings.append("eligible_cut_age")
    if now - row["cut"] > 7200:
        breach.append("data_loss_window")
    if row["verified"] - row["cut"] > 2700 or (row["cut_ready"] and now - row["cut_ready"] > 2700):
        warnings.append("backup_verification")
    if row["cut_ready"] > snapshot:
        raise ValueError()
    recovery = row["emergency_free"] < row["emergency_required"] or not row["clock_trusted"]
    return dict(stop_normal=hold, check=warnings, stop_recovery=recovery, breached=breach)


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384:
            raise ValueError()
        actions = check(decode(raw), int(time.time()))
    except Exception:
        actions = dict(stop_normal=["invalid_observation"], stop_recovery=True, check=[], breached=[])
    print(json.dumps(actions, sort_keys=True))
    sys.exit(2 if actions["stop_normal"] or actions["stop_recovery"] or actions["breached"]
             else 1 if actions["check"] else 0)
