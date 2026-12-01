"""Drift Agent: detects 'Free-to-Paid' bait-and-switch escalation against a saved baseline."""

from __future__ import annotations

import re
from typing import Any

from agents.analyst_agent import AnalystAgent
from agents.schemas import DriftReport, ExtractedPostingFeatures, FieldChange

_LABELS = {
    "payment_required": "Payment Required",
    "registration_fee": "Registration / Upfront Fee",
    "stipend": "Stipend / Compensation",
    "fake_certificate_offer": "Certificate Incentive",
    "recruiter_email_type": "Recruiter Email Type",
    "suspicious_email_domain": "Suspicious Email Domain",
    "urgency_score": "Urgency Language Score",
    "phishing_language_score": "Phishing Language Score",
    "emotional_manipulation_score": "Emotional Manipulation Score",
    "trust_signal_score": "Trust Signal Score",
    "verification_status": "Verification Status",
    "work_mode": "Work Mode",
}

_BAIT_PATTERNS = [
    (r"registration\s+fee|training\s+fee|onboarding\s+fee|certificate\s+fee|security\s+deposit|refundable\s+deposit|laptop\s+deposit|kit\s+fee|verification\s+fee",
     "Follow-up message introduces an upfront fee or refundable deposit."),
    (r"upi|gpay|google\s*pay|phonepe|paytm|qr\s*code|bank\s*transfer|neft|imps|pay\s+(?:rs\.?|inr|₹|\$)\s*\d+",
     "Follow-up requests direct payment via UPI, QR code, wallet, or bank transfer."),
    (r"whatsapp|telegram",
     "Recruiter moved communication to an informal messaging channel (WhatsApp/Telegram)."),
    (r"within\s+\d+\s+hours?|today\s+only|last\s+chance|urgent|slot\s+will\s+be\s+cancelled|forfeit",
     "Follow-up uses artificial urgency or deadline pressure."),
    (r"aadhar|aadhaar|pan\s*card|bank\s+details|otp|kyc",
     "Follow-up requests sensitive personal identity or banking details."),
]


class DriftAgent:
    """Compares a baseline posting snapshot against a recruiter follow-up message."""

    def __init__(self, analyst: AnalystAgent | None = None):
        self.analyst = analyst or AnalystAgent()

    async def evaluate_drift(
        self,
        *,
        listing_id: str,
        baseline_text: str,
        baseline_features: dict[str, Any],
        baseline_ml: dict[str, Any],
        follow_up_text: str,
        channel: str = "whatsapp",
    ) -> tuple[ExtractedPostingFeatures, DriftReport]:
        import asyncio

        combined_text = (
            f"{baseline_text or ''}\n\n"
            f"--- RECRUITER FOLLOW-UP ({channel.upper()}) ---\n"
            f"{follow_up_text}"
        ).strip()

        (followup_feats_model, _, _, _), (isolated_feats, _, _, _) = await asyncio.gather(
            self.analyst.analyze(combined_text),
            self.analyst.analyze(follow_up_text),
        )

        merged = dict(baseline_features)
        iso = isolated_feats.to_ml_dict()
        comb = followup_feats_model.to_ml_dict()

        # Escalate risk fields if follow-up introduces fees, phishing, urgency, or unverified channels
        if iso.get("payment_required") == 1 or comb.get("payment_required") == 1:
            merged["payment_required"] = 1
        merged["registration_fee"] = max(
            float(baseline_features.get("registration_fee") or 0),
            float(iso.get("registration_fee") or 0),
            float(comb.get("registration_fee") or 0),
        )
        if merged["registration_fee"] > 0:
            merged["payment_required"] = 1
        if iso.get("fake_certificate_offer") == 1:
            merged["fake_certificate_offer"] = 1
        if channel.lower() in ("whatsapp", "telegram") or iso.get("suspicious_email_domain") == 1:
            merged["suspicious_email_domain"] = 1
            merged["verification_status"] = 0

        for score_key in (
            "urgency_score",
            "phishing_language_score",
            "emotional_manipulation_score",
            "keyword_spam_score",
            "vague_description_score",
        ):
            merged[score_key] = max(
                float(baseline_features.get(score_key) or 0),
                float(iso.get(score_key) or 0),
                float(comb.get(score_key) or 0),
            )

        if merged.get("payment_required") == 1 and baseline_features.get("payment_required", 0) == 0:
            merged["trust_signal_score"] = min(float(baseline_features.get("trust_signal_score") or 50), 20.0)
        elif iso.get("trust_signal_score") is not None:
            merged["trust_signal_score"] = min(
                float(baseline_features.get("trust_signal_score") or 60),
                float(iso["trust_signal_score"]),
            )

        followup_validated = ExtractedPostingFeatures(**merged)
        return followup_validated, self._build_placeholder_report(
            listing_id=listing_id,
            baseline_features=baseline_features,
            baseline_ml=baseline_ml,
            followup_features=followup_validated.to_ml_dict(),
            follow_up_text=follow_up_text,
            channel=channel,
        )

    def _build_placeholder_report(
        self,
        *,
        listing_id: str,
        baseline_features: dict[str, Any],
        baseline_ml: dict[str, Any],
        followup_features: dict[str, Any],
        follow_up_text: str,
        channel: str,
    ) -> DriftReport:
        # Finalize after orchestrator runs predict_job on followup_features
        return self.finalize_report(
            listing_id=listing_id,
            baseline_features=baseline_features,
            baseline_ml=baseline_ml,
            followup_features=followup_features,
            followup_ml=baseline_ml,
            follow_up_text=follow_up_text,
            channel=channel,
        )

    def finalize_report(
        self,
        *,
        listing_id: str,
        baseline_features: dict[str, Any],
        baseline_ml: dict[str, Any],
        followup_features: dict[str, Any],
        followup_ml: dict[str, Any],
        follow_up_text: str,
        channel: str,
    ) -> DriftReport:
        base_prob = float(baseline_ml.get("fraud_probability", 0.0))
        new_prob = float(followup_ml.get("fraud_probability", 0.0))
        prob_delta = round(new_prob - base_prob, 4)

        changed_fields: list[FieldChange] = []
        for key, label in _LABELS.items():
            old_v = baseline_features.get(key)
            new_v = followup_features.get(key)
            if old_v == new_v:
                continue
            if old_v is None and new_v is None:
                continue
            if old_v is None and new_v in (0, 0.0, "missing") and key in ("registration_fee", "payment_required"):
                continue
            sev: str = "info"
            note = f"Changed from {old_v!r} to {new_v!r}."
            if key in ("payment_required", "registration_fee") and (new_v or 0) > (old_v or 0):
                sev = "critical"
                note = "Free-to-Paid escalation: payment/fee introduced after initial listing."
            elif key in ("phishing_language_score", "urgency_score", "emotional_manipulation_score") and float(new_v or 0) - float(old_v or 0) >= 20:
                sev = "warning"
                note = f"Risk score spiked by +{round(float(new_v or 0) - float(old_v or 0), 1)}."
            elif key == "trust_signal_score" and float(new_v or 100) < float(old_v or 100) - 15:
                sev = "warning"
                note = "Trust signal dropped significantly."

            changed_fields.append(
                FieldChange(
                    field=key,
                    label=label,
                    baseline_value=old_v,
                    new_value=new_v,
                    severity=sev,  # type: ignore[arg-type]
                    note=note,
                )
            )

        ft_lower = follow_up_text.lower()
        drift_reasons: list[str] = []
        for pattern, msg in _BAIT_PATTERNS:
            if re.search(pattern, ft_lower):
                drift_reasons.append(msg)

        free_to_paid_switch = (
            float(baseline_features.get("payment_required") or 0) == 0
            and float(followup_features.get("payment_required") or 0) == 1
        ) or (
            float(baseline_features.get("registration_fee") or 0) == 0
            and float(followup_features.get("registration_fee") or 0) > 0
        )

        bait_and_switch_detected = bool(
            free_to_paid_switch
            or (prob_delta >= 0.25)
            or (len(drift_reasons) >= 2 and new_prob >= 0.5)
        )

        if free_to_paid_switch or prob_delta >= 0.45 or (bait_and_switch_detected and new_prob >= 0.7):
            severity = "Critical"
        elif bait_and_switch_detected or prob_delta >= 0.15:
            severity = "Moderate"
        elif prob_delta > 0.02 or len(changed_fields) > 0:
            severity = "Low"
        else:
            severity = "None"

        if free_to_paid_switch:
            summary = (
                f"CRITICAL BAIT-AND-SWITCH DETECTED ({channel}): The baseline posting required no payment "
                f"(fraud prob {base_prob:.1%}), but the follow-up introduced an upfront fee/payment demand, "
                f"pushing fraud probability to {new_prob:.1%} (+{prob_delta:.1%})."
            )
        elif bait_and_switch_detected:
            summary = (
                f"High-risk post-application drift detected via {channel}: fraud probability increased from "
                f"{base_prob:.1%} to {new_prob:.1%} ({prob_delta:+.1%})."
            )
        else:
            summary = (
                f"Follow-up analyzed ({channel}): fraud probability moved from {base_prob:.1%} to "
                f"{new_prob:.1%} ({prob_delta:+.1%})."
            )

        actions = (
            [
                "Do NOT pay any registration, training, certificate, or refundable security fee.",
                "Do NOT share Aadhaar/PAN, bank details, OTPs, or scan UPI QR codes.",
                "Verify directly via the company's official career domain and report the listing.",
            ]
            if bait_and_switch_detected
            else [
                "Keep all communication on official corporate email domains.",
                "Re-run drift check if the recruiter later requests money or off-platform payments.",
            ]
        )

        return DriftReport(
            listing_id=listing_id,
            baseline_fraud_prob=round(base_prob, 4),
            new_fraud_prob=round(new_prob, 4),
            prob_delta=prob_delta,
            baseline_risk_category=str(baseline_ml.get("risk_category", "Unknown")),
            new_risk_category=str(followup_ml.get("risk_category", "Unknown")),
            bait_and_switch_detected=bait_and_switch_detected,
            drift_severity=severity,  # type: ignore[arg-type]
            changed_fields=changed_fields,
            drift_reasons=drift_reasons,
            summary=summary,
            recommended_actions=actions,
        )
