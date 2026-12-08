"""
anomaly.py — Kiosk anomaly detection and automatic quarantine (Step 13).

Monitors edge submissions from library kiosks and detects:
1. Event bursts (z-score of recent submissions/min vs baseline + hard burst threshold)
2. Repeated HMAC-SHA256 verification failures (possible tampering / rogue kiosk)
3. Odd-hour activity (outside normal library operating hours 07:00 - 22:00)
4. Excessive PIN brute-force failures (triggered from Honey Encryption demo or kiosk auth)

When an anomaly threshold is breached, the kiosk is automatically quarantined
and subsequent submissions are rejected by the edge server (HTTP 403).
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional, Tuple


@dataclass
class KioskTelemetry:
    kiosk_id: str
    branch: str
    total_events: int = 0
    hmac_failures: int = 0
    consecutive_hmac_failures: int = 0
    pin_failures: int = 0
    odd_hour_events: int = 0
    recent_timestamps: Deque[float] = field(default_factory=lambda: deque(maxlen=50))
    last_z_score: float = 0.0
    last_seen: Optional[str] = None
    quarantined: bool = False
    quarantine_reason: Optional[str] = None
    quarantined_at: Optional[str] = None


class AnomalyDetector:
    """
    Step 13: Real-time z-score & threshold-based kiosk anomaly detector.
    """

    BURST_WINDOW_SEC = 60.0
    BURST_HARD_LIMIT = 8          # >= 8 events within 60s from a single kiosk
    Z_SCORE_THRESHOLD = 2.5       # z-score >= 2.5 triggers burst alert
    HMAC_FAIL_LIMIT = 3           # >= 3 HMAC failures -> quarantine
    PIN_FAIL_LIMIT = 5            # >= 5 PIN failures -> quarantine
    OPEN_HOUR = 7                 # 07:00
    CLOSE_HOUR = 22               # 22:00

    # Baseline normal rate across library kiosks (events per 60s window)
    BASELINE_MEAN_RATE = 1.5
    BASELINE_STD_RATE = 1.2

    def __init__(self) -> None:
        self.kiosks: Dict[str, KioskTelemetry] = {}
        self.alerts: List[Dict[str, str]] = []
        self._seed_default_kiosks()

    def _seed_default_kiosks(self) -> None:
        defaults = [
            ("kiosk-central-01", "Central"),
            ("kiosk-central-02", "Central"),
            ("kiosk-north-01", "North"),
            ("kiosk-south-01", "South"),
        ]
        for kid, branch in defaults:
            self.kiosks[kid] = KioskTelemetry(kiosk_id=kid, branch=branch)

    def ensure_kiosk(self, kiosk_id: str, branch: str = "Central") -> KioskTelemetry:
        if kiosk_id not in self.kiosks:
            self.kiosks[kiosk_id] = KioskTelemetry(kiosk_id=kiosk_id, branch=branch)
        return self.kiosks[kiosk_id]

    def is_quarantined(self, kiosk_id: str) -> Tuple[bool, Optional[str]]:
        t = self.kiosks.get(kiosk_id)
        if t and t.quarantined:
            return True, t.quarantine_reason
        return False, None

    def _quarantine(self, t: KioskTelemetry, reason: str) -> None:
        if not t.quarantined:
            t.quarantined = True
            t.quarantine_reason = reason
            t.quarantined_at = datetime.now(timezone.utc).isoformat()
            self._log_alert(t.kiosk_id, t.branch, "QUARANTINED", reason)

    def _log_alert(self, kiosk_id: str, branch: str, severity: str, message: str) -> None:
        self.alerts.insert(
            0,
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "kiosk_id": kiosk_id,
                "branch": branch,
                "severity": severity,
                "message": message,
            },
        )
        self.alerts = self.alerts[:40]

    def _compute_burst_zscore(self, t: KioskTelemetry, now_epoch: float) -> Tuple[int, float]:
        cutoff = now_epoch - self.BURST_WINDOW_SEC
        recent_count = sum(1 for ts in t.recent_timestamps if ts >= cutoff)
        z = (recent_count - self.BASELINE_MEAN_RATE) / self.BASELINE_STD_RATE
        return recent_count, round(z, 2)

    def record_submission(
        self,
        kiosk_id: str,
        branch: str,
        hmac_valid: bool,
        timestamp_iso: Optional[str] = None,
        count_for_burst: bool = True,
        simulated_hour: Optional[int] = None,
    ) -> Dict[str, object]:
        """
        Evaluate a kiosk submission for burst rate, HMAC failures, and odd hours.
        Returns status dict indicating whether the kiosk was flagged or quarantined.
        """
        t = self.ensure_kiosk(kiosk_id, branch)
        now = datetime.now(timezone.utc)
        now_epoch = now.timestamp()
        t.last_seen = timestamp_iso or now.isoformat()

        if count_for_burst:
            t.total_events += 1
            t.recent_timestamps.append(now_epoch)

        reasons: List[str] = []

        # 1. HMAC tampering check
        if not hmac_valid:
            t.hmac_failures += 1
            t.consecutive_hmac_failures += 1
            self._log_alert(
                kiosk_id,
                t.branch,
                "HMAC_FAIL",
                f"Invalid HMAC-SHA256 tag (failure #{t.hmac_failures})",
            )
            if t.hmac_failures >= self.HMAC_FAIL_LIMIT:
                reasons.append(f"Repeated HMAC failures ({t.hmac_failures} >= {self.HMAC_FAIL_LIMIT})")
        else:
            t.consecutive_hmac_failures = 0

        # 2. Burst rate z-score check
        if count_for_burst:
            recent_count, z = self._compute_burst_zscore(t, now_epoch)
            t.last_z_score = z
            if recent_count >= self.BURST_HARD_LIMIT or z >= self.Z_SCORE_THRESHOLD:
                reasons.append(
                    f"Abnormal submission burst ({recent_count} events/60s, z-score={z})"
                )

        # 3. Odd hours check (only when explicitly simulated or timestamp hour is odd)
        hour_to_check = simulated_hour
        if hour_to_check is None and timestamp_iso:
            try:
                parsed = datetime.fromisoformat(timestamp_iso.replace("Z", "+00:00"))
                # Only trigger odd-hour anomaly if an explicit out-of-hours timestamp was supplied
                # outside normal local seed simulation unless simulated_hour is set
                hour_to_check = parsed.hour
            except ValueError:
                hour_to_check = None

        if hour_to_check is not None and (hour_to_check < self.OPEN_HOUR or hour_to_check >= self.CLOSE_HOUR):
            t.odd_hour_events += 1
            self._log_alert(
                kiosk_id,
                t.branch,
                "ODD_HOUR",
                f"Activity at {hour_to_check:02d}:00 outside operating hours ({self.OPEN_HOUR:02d}:00-{self.CLOSE_HOUR:02d}:00)",
            )
            if t.odd_hour_events >= 2:
                reasons.append(f"Repeated odd-hour activity ({hour_to_check:02d}:00)")

        if reasons:
            combined = "; ".join(reasons)
            self._quarantine(t, combined)
            return {"flagged": True, "quarantined": True, "reason": combined, "z_score": t.last_z_score}

        return {"flagged": False, "quarantined": t.quarantined, "reason": None, "z_score": t.last_z_score}

    def record_pin_failure(self, kiosk_id: str, branch: str = "Central") -> Dict[str, object]:
        """Record a failed kiosk PIN attempt (Step 8 + Step 13)."""
        t = self.ensure_kiosk(kiosk_id, branch)
        t.pin_failures += 1
        t.last_seen = datetime.now(timezone.utc).isoformat()
        self._log_alert(
            kiosk_id,
            t.branch,
            "PIN_FAIL",
            f"Incorrect kiosk PIN attempt #{t.pin_failures}",
        )
        if t.pin_failures >= self.PIN_FAIL_LIMIT:
            reason = f"Excessive PIN brute-force failures ({t.pin_failures} >= {self.PIN_FAIL_LIMIT})"
            self._quarantine(t, reason)
            return {"quarantined": True, "reason": reason, "pin_failures": t.pin_failures}
        return {"quarantined": t.quarantined, "reason": t.quarantine_reason, "pin_failures": t.pin_failures}

    def release_quarantine(self, kiosk_id: str) -> bool:
        """Allow an admin/demo reset to clear quarantine on a kiosk."""
        t = self.kiosks.get(kiosk_id)
        if not t:
            return False
        t.quarantined = False
        t.quarantine_reason = None
        t.quarantined_at = None
        t.hmac_failures = 0
        t.consecutive_hmac_failures = 0
        t.pin_failures = 0
        t.odd_hour_events = 0
        t.recent_timestamps.clear()
        t.last_z_score = 0.0
        self._log_alert(kiosk_id, t.branch, "RELEASED", "Kiosk cleared and restored to active duty")
        return True

    def reset_all(self) -> None:
        self.kiosks.clear()
        self.alerts.clear()
        self._seed_default_kiosks()

    def get_status(self) -> Dict[str, object]:
        kiosk_list = []
        quarantined_list = []
        for t in sorted(self.kiosks.values(), key=lambda x: x.kiosk_id):
            item = {
                "kiosk_id": t.kiosk_id,
                "branch": t.branch,
                "status": "QUARANTINED" if t.quarantined else "ACTIVE",
                "quarantined": t.quarantined,
                "quarantine_reason": t.quarantine_reason,
                "quarantined_at": t.quarantined_at,
                "total_events": t.total_events,
                "hmac_failures": t.hmac_failures,
                "pin_failures": t.pin_failures,
                "odd_hour_events": t.odd_hour_events,
                "z_score": t.last_z_score,
                "last_seen": t.last_seen,
            }
            kiosk_list.append(item)
            if t.quarantined:
                quarantined_list.append(item)

        return {
            "total_kiosks": len(kiosk_list),
            "active_count": len(kiosk_list) - len(quarantined_list),
            "quarantined_count": len(quarantined_list),
            "kiosks": kiosk_list,
            "quarantined_kiosks": quarantined_list,
            "alerts": self.alerts[:20],
            "thresholds": {
                "burst_limit_per_60s": self.BURST_HARD_LIMIT,
                "z_score_threshold": self.Z_SCORE_THRESHOLD,
                "hmac_fail_limit": self.HMAC_FAIL_LIMIT,
                "pin_fail_limit": self.PIN_FAIL_LIMIT,
                "operating_hours": f"{self.OPEN_HOUR:02d}:00 - {self.CLOSE_HOUR:02d}:00",
            },
        }
