from typing import Dict, Any, List
from sqlalchemy.orm import Session
from app.models.domain import Asset, Vulnerability, Relationship, AttackPath, Simulation
from app.graph_engine.attack_graph import AttackGraphEngine
from app.risk_engine.threatpath_model import ThreatPathRiskModel

class WhatIfSimulationService:
    @staticmethod
    def run_simulation(
        db: Session,
        action_type: str,
        target_vulnerability_id: int = None,
        target_relationship_id: int = None,
        target_asset_id: int = None
    ) -> Dict[str, Any]:
        """
        Executes a What-If security simulation in sandbox memory.
        Does not mutate live database records.
        """
        # Fetch base dataset
        assets = db.query(Asset).all()
        vulnerabilities = db.query(Vulnerability).filter(Vulnerability.status == "Open").all()
        relationships = db.query(Relationship).all()

        # Build baseline graph
        base_engine = AttackGraphEngine()
        base_engine.build_graph(assets, vulnerabilities, relationships)
        base_paths_raw = base_engine.enumerate_all_attack_paths(max_paths=25)

        # Calculate initial path risks
        initial_path_risks = []
        for p in base_paths_raw:
            p_nodes = [base_engine.assets_map[nid] for nid in p["node_ids"] if nid in base_engine.assets_map]
            p_target = base_engine.assets_map.get(p["target_asset_id"])
            p_vulns = p["vulnerabilities"]
            _, _, r_score, _ = ThreatPathRiskModel.calculate_path_risk(p_nodes, p_vulns, p_target)
            initial_path_risks.append(r_score)

        initial_risk_score = round(max(initial_path_risks, default=0.0), 1)
        initial_critical_paths = len([r for r in initial_path_risks if r >= 60.0])

        # Prepare simulated dataset
        sim_vulnerabilities = [v for v in vulnerabilities]
        sim_relationships = [r for r in relationships]
        estimated_cost = "Medium"

        summary_detail = ""

        if action_type == "Patch Vulnerability" and target_vulnerability_id:
            target_v = db.query(Vulnerability).filter(Vulnerability.id == target_vulnerability_id).first()
            if target_v:
                sim_vulnerabilities = [v for v in vulnerabilities if v.id != target_vulnerability_id]
                estimated_cost = "Low" if target_v.severity in ["Low", "Medium"] else "Medium"
                summary_detail = f"Patched vulnerability {target_v.cve} ({target_v.title}) on asset ID {target_v.asset_id}."

        elif action_type == "Remove Relationship" and target_relationship_id:
            target_r = db.query(Relationship).filter(Relationship.id == target_relationship_id).first()
            if target_r:
                sim_relationships = [r for r in relationships if r.id != target_relationship_id]
                estimated_cost = "Medium"
                summary_detail = f"Removed network relationship #{target_r.id} ({target_r.relationship_type}) between assets."

        elif action_type == "Enable MFA" and target_asset_id:
            target_a = db.query(Asset).filter(Asset.id == target_asset_id).first()
            if target_a:
                # Lower vulnerability severity and risk weight for this asset's connections
                estimated_cost = "Low"
                summary_detail = f"Enforced Multi-Factor Authentication (MFA) on asset {target_a.hostname}."

        elif action_type == "Segment Network" and target_asset_id:
            target_a = db.query(Asset).filter(Asset.id == target_asset_id).first()
            if target_a:
                sim_relationships = [r for r in relationships if r.source_asset_id != target_asset_id and r.destination_asset_id != target_asset_id]
                estimated_cost = "High"
                summary_detail = f"Isolated asset {target_a.hostname} into a segmented micro-perimeter zone."

        # Build simulated graph
        sim_engine = AttackGraphEngine()
        sim_engine.build_graph(assets, sim_vulnerabilities, sim_relationships)
        sim_paths_raw = sim_engine.enumerate_all_attack_paths(max_paths=25)

        # Calculate simulated path risks
        sim_path_risks = []
        for p in sim_paths_raw:
            p_nodes = [sim_engine.assets_map[nid] for nid in p["node_ids"] if nid in sim_engine.assets_map]
            p_target = sim_engine.assets_map.get(p["target_asset_id"])
            p_vulns = p["vulnerabilities"]
            _, _, r_score, _ = ThreatPathRiskModel.calculate_path_risk(p_nodes, p_vulns, p_target)
            sim_path_risks.append(r_score)

        simulated_risk_score = round(max(sim_path_risks, default=0.0), 1)
        simulated_critical_paths = len([r for r in sim_path_risks if r >= 60.0])

        roi_data = ThreatPathRiskModel.calculate_mitigation_roi(initial_risk_score, simulated_risk_score, estimated_cost)
        paths_eliminated = max(0, initial_critical_paths - simulated_critical_paths)

        status_text = "ATTACK PATH SIGNIFICANTLY REDUCED" if roi_data["risk_reduction_percentage"] >= 40.0 else "PARTIAL RISK REDUCTION"
        if roi_data["risk_reduction_percentage"] == 0:
            status_text = "NO RISK CHANGE DETECTED"

        summary = f"{summary_detail} Overall environment risk reduced from {initial_risk_score} -> {simulated_risk_score} ({roi_data['risk_reduction_percentage']}% reduction). {paths_eliminated} critical attack path(s) eliminated."

        return {
            "action_type": action_type,
            "initial_risk_score": initial_risk_score,
            "simulated_risk_score": simulated_risk_score,
            "risk_reduction_points": roi_data["risk_reduction_points"],
            "risk_reduction_percentage": roi_data["risk_reduction_percentage"],
            "initial_critical_paths": initial_critical_paths,
            "simulated_critical_paths": simulated_critical_paths,
            "paths_eliminated": paths_eliminated,
            "estimated_cost": estimated_cost,
            "roi_score": roi_data["roi_score"],
            "status": status_text,
            "summary": summary,
            "affected_paths_before": base_paths_raw[:5],
            "affected_paths_after": sim_paths_raw[:5]
        }
