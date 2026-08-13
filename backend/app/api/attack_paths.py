from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.domain import Asset, Vulnerability, Relationship, AttackPath, MitreTechnique, User
from app.schemas.domain import AttackPathResponse, AttackPathNodeInfo, AttackPathEdgeInfo
from app.graph_engine.attack_graph import AttackGraphEngine
from app.risk_engine.threatpath_model import ThreatPathRiskModel
from app.auth.security import get_current_user
from app.utils.audit import log_security_event

router = APIRouter(prefix="/attack-paths", tags=["Attack Paths"])

def _build_attack_path_response(p: dict, assets_map: dict, vulns_map: dict, rels_map: dict, mitre_map: dict) -> AttackPathResponse:
    node_ids = p.get("node_ids", [])
    edge_ids = p.get("edge_ids", [])
    
    nodes_info = []
    vulnerabilities_used = []
    
    for nid in node_ids:
        asset = assets_map.get(nid)
        if asset:
            node_vulns = vulns_map.get(nid, [])
            v_dicts = [
                {
                    "id": v.id,
                    "cve": v.cve,
                    "title": v.title,
                    "severity": v.severity,
                    "cvss_score": v.cvss_score,
                    "exploitability": v.exploitability,
                    "remediation": v.remediation
                } for v in node_vulns
            ]
            vulnerabilities_used.extend(v_dicts)
            nodes_info.append(AttackPathNodeInfo(
                asset_id=asset.id,
                hostname=asset.hostname,
                asset_type=asset.asset_type,
                criticality=asset.criticality,
                exposure=asset.exposure,
                vulnerabilities=v_dicts
            ))

    edges_info = []
    for eid in edge_ids:
        rel = rels_map.get(eid)
        if rel:
            edges_info.append(AttackPathEdgeInfo(
                relationship_id=rel.id,
                source_id=rel.source_asset_id,
                destination_id=rel.destination_asset_id,
                relationship_type=rel.relationship_type
            ))

    entry_asset = assets_map.get(p["entry_point_id"])
    target_asset = assets_map.get(p["target_asset_id"])

    # Calculate risk scores using ThreatPath Risk Model
    p_nodes = [assets_map[nid] for nid in node_ids if nid in assets_map]
    p_vulns = [v for nid in node_ids for v in vulns_map.get(nid, [])]
    
    expl_score, imp_score, r_score, severity = ThreatPathRiskModel.calculate_path_risk(p_nodes, p_vulns, target_asset)
    why_high_risk = ThreatPathRiskModel.generate_why_high_risk_explanation(entry_asset, target_asset, p_vulns, len(node_ids), r_score)

    # MITRE ATT&CK Mapping
    mitre_techniques = []
    if entry_asset and entry_asset.exposure == "Internet-Facing":
        mitre_techniques.append({"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"})
    
    mitre_techniques.append({"technique_id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion"})
    mitre_techniques.append({"technique_id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement"})
    
    if target_asset and target_asset.is_critical_target:
        mitre_techniques.append({"technique_id": "T1565", "name": "Data Manipulation / Exfiltration", "tactic": "Impact"})

    explanation_text = (
        f"Simulated attack vector originating from '{entry_asset.hostname if entry_asset else 'Internet'}' "
        f"traversing {len(node_ids)} nodes to compromise critical target '{target_asset.name if target_asset else 'Target'}' "
        f"with a ThreatPath Risk Score of {r_score}/100."
    )

    return AttackPathResponse(
        id=p.get("id", 1),
        path_id=p.get("path_id", "AP-001"),
        entry_point_id=p["entry_point_id"],
        target_asset_id=p["target_asset_id"],
        entry_point_hostname=entry_asset.hostname if entry_asset else "Unknown",
        target_hostname=target_asset.hostname if target_asset else "Unknown",
        nodes=nodes_info,
        edges=edges_info,
        vulnerabilities_used=vulnerabilities_used,
        mitre_techniques=mitre_techniques,
        path_length=len(node_ids),
        exploitability_score=expl_score,
        impact_score=imp_score,
        risk_score=r_score,
        severity=severity,
        status="Active",
        explanation=explanation_text,
        why_high_risk=why_high_risk,
        created_at=entry_asset.created_at if entry_asset else None
    )

@router.get("", response_model=List[AttackPathResponse])
def list_attack_paths(
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).filter(Vulnerability.status == "Open").all()
    relationships = db.query(Relationship).all()

    assets_map = {a.id: a for a in assets}
    vulns_map = {}
    for v in vulns:
        if v.asset_id not in vulns_map:
            vulns_map[v.asset_id] = []
        vulns_map[v.asset_id].append(v)
    rels_map = {r.id: r for r in relationships}

    engine = AttackGraphEngine()
    engine.build_graph(assets, vulns, relationships)
    raw_paths = engine.enumerate_all_attack_paths(max_paths=25)

    results = []
    for idx, p in enumerate(raw_paths):
        p["id"] = idx + 1
        resp = _build_attack_path_response(p, assets_map, vulns_map, rels_map, {})
        if severity and resp.severity != severity:
            continue
        results.append(resp)

    # Sort descending by risk score
    results.sort(key=lambda x: x.risk_score, reverse=True)
    return results

@router.post("/analyze", response_model=List[AttackPathResponse])
def analyze_attack_paths(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """
    Triggers on-demand attack path re-analysis of the graph topology.
    """
    log_security_event(db, current_user, "Analyze", "AttackGraph", "Topology", "Re-analyzed graph topology for attack paths")
    return list_attack_paths(db=db, current_user=current_user)
