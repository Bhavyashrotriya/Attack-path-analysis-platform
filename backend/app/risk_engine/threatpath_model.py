from typing import List, Dict, Any, Tuple

# Multipliers for ThreatPath Risk Model
SEVERITY_SCORES = {
    "Low": 2.5,
    "Medium": 5.5,
    "High": 8.0,
    "Critical": 10.0
}

EXPLOITABILITY_MULTIPLIERS = {
    "Difficult": 0.4,
    "Moderate": 0.7,
    "Easy": 1.0
}

CRITICALITY_MULTIPLIERS = {
    "Low": 0.3,
    "Medium": 0.6,
    "High": 0.8,
    "Critical": 1.0
}

EXPOSURE_MULTIPLIERS = {
    "Internal": 0.4,
    "Restricted": 0.7,
    "Internet-Facing": 1.0
}

COST_WEIGHTS = {
    "Low": 1.0,
    "Medium": 2.5,
    "High": 5.0
}

class ThreatPathRiskModel:
    """
    Transparent scoring model for calculating risk of individual vulnerabilities,
    multi-hop attack paths, and entire enterprise environment.
    """

    @staticmethod
    def calculate_vulnerability_risk(cvss: float, severity: str, exploitability: str, asset_criticality: str, asset_exposure: str) -> float:
        """
        Calculates vulnerability contextual risk score (0 to 100).
        """
        sev_factor = cvss if cvss > 0 else SEVERITY_SCORES.get(severity, 5.0)
        expl_mult = EXPLOITABILITY_MULTIPLIERS.get(exploitability, 0.7)
        crit_mult = CRITICALITY_MULTIPLIERS.get(asset_criticality, 0.6)
        exp_mult = EXPOSURE_MULTIPLIERS.get(asset_exposure, 0.7)

        raw_score = (sev_factor * 10.0) * expl_mult * crit_mult * exp_mult
        return min(100.0, round(raw_score, 1))

    @staticmethod
    def calculate_path_risk(nodes: List[Any], vulnerabilities: List[Any], target_asset: Any) -> Tuple[float, float, float, str]:
        """
        Calculates (exploitability_score, impact_score, risk_score, severity) for an attack path.
        """
        if not nodes:
            return 0.0, 0.0, 0.0, "Low"

        entry_node = nodes[0]
        entry_exposure = getattr(entry_node, "exposure", "Internal")
        entry_exp_mult = EXPOSURE_MULTIPLIERS.get(entry_exposure, 0.7)

        # Exploitability component: max vulnerability CVSS and ease of exploit along path
        if vulnerabilities:
            max_cvss = max([v.cvss_score for v in vulnerabilities], default=5.0)
            avg_expl = sum([EXPLOITABILITY_MULTIPLIERS.get(v.exploitability, 0.7) for v in vulnerabilities]) / len(vulnerabilities)
        else:
            max_cvss = 4.0
            avg_expl = 0.5

        exploitability_score = round(min(100.0, (max_cvss * 10.0) * avg_expl * entry_exp_mult), 1)

        # Impact component: target asset criticality + intermediate asset criticalities
        target_crit = getattr(target_asset, "criticality", "Medium")
        target_crit_mult = CRITICALITY_MULTIPLIERS.get(target_crit, 0.6)
        target_is_critical = getattr(target_asset, "is_critical_target", False)
        
        if target_is_critical or target_crit == "Critical":
            target_crit_mult = 1.0

        # Short path bonus (shorter path = higher threat speed)
        path_length = len(nodes)
        path_speed_multiplier = max(0.6, 1.1 - (path_length * 0.05))

        impact_score = round(min(100.0, 100.0 * target_crit_mult * path_speed_multiplier), 1)

        # Combined ThreatPath Risk Score
        risk_score = round(min(100.0, (exploitability_score * 0.55) + (impact_score * 0.45)), 1)

        if risk_score >= 81.0:
            severity = "Critical"
        elif risk_score >= 61.0:
            severity = "High"
        elif risk_score >= 31.0:
            severity = "Medium"
        else:
            severity = "Low"

        return exploitability_score, impact_score, risk_score, severity

    @staticmethod
    def generate_why_high_risk_explanation(entry_asset: Any, target_asset: Any, vulnerabilities: List[Any], path_length: int, risk_score: float) -> List[str]:
        """
        Generates actionable 'Why is this High Risk?' justification points.
        """
        reasons = []

        if getattr(entry_asset, "exposure", "") == "Internet-Facing":
            reasons.append(f"Entry point '{entry_asset.hostname}' is Internet-Facing, allowing unauthenticated initial access from public net.")
        
        crit_vulns = [v for v in vulnerabilities if v.cvss_score >= 8.0 or v.severity == "Critical"]
        if crit_vulns:
            v_titles = ", ".join([f"{v.cve} ({v.title})" for v in crit_vulns[:2]])
            reasons.append(f"Contains critical vulnerability: {v_titles}.")

        easy_exploit = any(v.exploitability == "Easy" for v in vulnerabilities)
        if easy_exploit:
            reasons.append("Exploitability is classified as EASY with high automated script availability.")

        if getattr(target_asset, "is_critical_target", False) or getattr(target_asset, "criticality", "") == "Critical":
            reasons.append(f"Direct path leads to High-Value Critical Asset '{target_asset.name}' ({target_asset.hostname}).")

        if path_length <= 3:
            reasons.append(f"Short attack path length ({path_length} hops), enabling rapid lateral movement.")
        else:
            reasons.append(f"Multi-hop path traverses {path_length} internal trust boundaries.")

        if risk_score >= 80:
            reasons.append("High business impact: compromise results in potential data breach or administrative takeover.")

        return reasons

    @staticmethod
    def calculate_mitigation_roi(initial_risk: float, final_risk: float, cost_estimate: str = "Medium") -> Dict[str, float]:
        """
        Calculates risk reduction delta, percentage, and ROI score.
        """
        risk_reduction = max(0.0, round(initial_risk - final_risk, 1))
        reduction_percentage = round((risk_reduction / initial_risk * 100.0) if initial_risk > 0 else 0.0, 1)
        cost_weight = COST_WEIGHTS.get(cost_estimate, 2.5)
        
        roi_score = round(risk_reduction / cost_weight, 1)
        return {
            "risk_reduction_points": risk_reduction,
            "risk_reduction_percentage": reduction_percentage,
            "cost_estimate": cost_estimate,
            "roi_score": roi_score
        }
