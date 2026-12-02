"""
Transparent Severity Assessment and Explainability Engine for AI-IDS.
Computes calibrated severity ratings (INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL)
and generates actionable, human-interpretable security analyst explanations.
"""
from typing import Dict, Any, List, Optional
from src.data.features import FlowFeatures


class SeverityAssessor:
    """Evaluates multi-signal threat severity and synthesizes analyst explanations."""

    SEVERITY_ORDER = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

    @classmethod
    def assess_severity(
        cls,
        flow: FlowFeatures,
        model_result: Dict[str, Any],
        signature_matches: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Synthesizes anomaly score, signature matches, and rate metrics into an explainable assessment.
        """
        is_anomaly = model_result.get("is_anomaly", False)
        anomaly_score = float(model_result.get("anomaly_score", 0.0))
        top_contributors = model_result.get("top_contributors", [])
        has_signatures = len(signature_matches) > 0

        # Calculate composite threat score
        base_threat_score = anomaly_score
        if has_signatures:
            # Upgrade threat when corroborated by signature rules
            base_threat_score = max(base_threat_score, 0.75)
            for sig in signature_matches:
                if sig.get("rule_severity") == "CRITICAL":
                    base_threat_score = max(base_threat_score, 0.95)
                elif sig.get("rule_severity") == "HIGH":
                    base_threat_score = max(base_threat_score, 0.85)

        # Map to calibrated severity tier
        if base_threat_score >= 0.88 or any(s.get("rule_severity") == "CRITICAL" for s in signature_matches):
            severity = "CRITICAL"
        elif base_threat_score >= 0.72 or any(s.get("rule_severity") == "HIGH" for s in signature_matches):
            severity = "HIGH"
        elif base_threat_score >= 0.55 or is_anomaly:
            severity = "MEDIUM"
        elif base_threat_score >= 0.35:
            severity = "LOW"
        else:
            severity = "INFORMATIONAL"

        threat_type = "hybrid" if (is_anomaly and has_signatures) else ("signature" if has_signatures else "anomaly")

        # Synthesize Title
        if has_signatures:
            sig_name = signature_matches[0]["rule_name"].replace("_", " ").title()
            title = f"{sig_name} [{severity}]"
            if is_anomaly:
                title += " with Correlated AI Anomaly"
        elif is_anomaly:
            lead_feat = top_contributors[0]["feature"] if top_contributors else "Flow Metrics"
            title = f"Statistical Behavioral Anomaly ({lead_feat.replace('_', ' ')}) [{severity}]"
        else:
            title = f"Monitored Network Flow [{severity}]"

        # Synthesize Detailed Analyst Explanation
        observed_summary = (
            f"Observed {flow.protocol} connection from {flow.source_ip}:{flow.source_port or 'N/A'} "
            f"to {flow.destination_ip}:{flow.destination_port or 'N/A'} "
            f"spanning {flow.flow_duration:.4f}s with {flow.flow_bytes:.0f} total bytes ({flow.flow_byte_rate:.1f} B/s)."
        )

        evidence_items = []
        if is_anomaly:
            thresh_val = model_result.get("threshold", "calibrated baseline")
            evidence_items.append(
                f"Model '{model_result.get('model_name')}' flagged flow with score {anomaly_score:.3f} "
                f"exceeding calibrated threshold ({thresh_val})."
            )
            for contributor in top_contributors:
                feat = contributor.get("feature")
                dev = contributor.get("deviation_ratio") or contributor.get("reconstruction_error")
                obs = contributor.get("observed_value")
                evidence_items.append(f"Metric '{feat}' exhibited extreme deviation ({dev}) with observed value {obs}.")

        for sig in signature_matches:
            evidence_items.append(f"Matched deterministic rule '{sig['rule_name']}': {sig['description']}.")

        # Recommended Action
        if severity in ["CRITICAL", "HIGH"]:
            recommended_action = (
                f"Urgent Analyst Review: Validate source IP {flow.source_ip} against threat intelligence feeds. "
                "Correlate endpoint process logs and firewall state tables for lateral movement or active DDoS."
            )
        elif severity == "MEDIUM":
            recommended_action = (
                f"Triage: Review flow characteristics for {flow.source_ip}. "
                "Determine if endpoint activity is legitimate heavy telemetry or automated reconnaissance."
            )
        else:
            recommended_action = "Routine Monitoring: No active intervention required unless part of a broader sequence."

        explanation = {
            "summary": observed_summary,
            "evidence": evidence_items,
            "top_contributors": top_contributors,
            "signature_matches": signature_matches,
            "anomaly_hypothesis": "Zero-day or unmodeled statistical flow deviation" if is_anomaly else "Baseline conforming",
            "recommended_action": recommended_action,
        }

        description = (
            f"{observed_summary}\n\n"
            f"Evidence:\n- " + "\n- ".join(evidence_items) + "\n\n"
            f"Analyst Recommendation:\n{recommended_action}"
        )

        return {
            "severity": severity,
            "threat_type": threat_type,
            "title": title,
            "description": description,
            "composite_score": round(base_threat_score, 4),
            "explanation": explanation,
        }
