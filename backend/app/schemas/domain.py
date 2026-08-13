import datetime
from typing import List, Optional, Any, Dict
from pydantic import BaseModel, EmailStr, Field

# User Schemas
class UserBase(BaseModel):
    username: str
    email: EmailStr
    role: str = "Security Analyst"

class UserCreate(UserBase):
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

class UserResponse(UserBase):
    id: int
    is_active: bool
    created_at: datetime.datetime

    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse

class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None

# Asset Schemas
class AssetBase(BaseModel):
    hostname: str
    name: str
    ip_address: str
    asset_type: str
    os: str
    environment: str
    owner: str
    department: str
    criticality: str
    exposure: str
    is_critical_target: bool = False
    description: Optional[str] = None
    tags: List[str] = []

class AssetCreate(AssetBase):
    pass

class AssetUpdate(BaseModel):
    hostname: Optional[str] = None
    name: Optional[str] = None
    ip_address: Optional[str] = None
    asset_type: Optional[str] = None
    os: Optional[str] = None
    environment: Optional[str] = None
    owner: Optional[str] = None
    department: Optional[str] = None
    criticality: Optional[str] = None
    exposure: Optional[str] = None
    is_critical_target: Optional[bool] = None
    description: Optional[str] = None
    tags: Optional[List[str]] = None

class AssetResponse(AssetBase):
    id: int
    created_at: datetime.datetime
    updated_at: datetime.datetime

    class Config:
        from_attributes = True

# Vulnerability Schemas
class VulnerabilityBase(BaseModel):
    vulnerability_id: str
    cve: str
    title: str
    description: str
    asset_id: int
    severity: str
    cvss_score: float
    exploitability: str
    privileges_required: str
    user_interaction: str
    attack_vector: str
    impact: str
    remediation: str
    status: str = "Open"

class VulnerabilityCreate(VulnerabilityBase):
    pass

class VulnerabilityUpdate(BaseModel):
    title: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    exploitability: Optional[str] = None
    remediation: Optional[str] = None
    status: Optional[str] = None

class VulnerabilityResponse(VulnerabilityBase):
    id: int
    discovered_at: datetime.datetime
    asset_hostname: Optional[str] = None

    class Config:
        from_attributes = True

# Relationship Schemas
class RelationshipBase(BaseModel):
    source_asset_id: int
    destination_asset_id: int
    relationship_type: str
    trust_level: str = "Medium"
    network_access: str = "Direct"
    authentication_required: bool = True
    privilege_required: str = "User"
    risk_weight: float = 1.0

class RelationshipCreate(RelationshipBase):
    pass

class RelationshipResponse(RelationshipBase):
    id: int
    source_hostname: Optional[str] = None
    destination_hostname: Optional[str] = None

    class Config:
        from_attributes = True

# Attack Path Schemas
class AttackPathNodeInfo(BaseModel):
    asset_id: int
    hostname: str
    asset_type: str
    criticality: str
    exposure: str
    vulnerabilities: List[Dict[str, Any]] = []

class AttackPathEdgeInfo(BaseModel):
    relationship_id: int
    source_id: int
    destination_id: int
    relationship_type: str

class AttackPathResponse(BaseModel):
    id: int
    path_id: str
    entry_point_id: int
    target_asset_id: int
    entry_point_hostname: str
    target_hostname: str
    nodes: List[AttackPathNodeInfo]
    edges: List[AttackPathEdgeInfo]
    vulnerabilities_used: List[Dict[str, Any]]
    mitre_techniques: List[Dict[str, Any]]
    path_length: int
    exploitability_score: float
    impact_score: float
    risk_score: float
    severity: str
    status: str
    explanation: str
    why_high_risk: List[str] = []
    created_at: datetime.datetime

    class Config:
        from_attributes = True

# MITRE Technique Schema
class MitreTechniqueResponse(BaseModel):
    id: int
    technique_id: str
    name: str
    tactic: str
    description: str

    class Config:
        from_attributes = True

# Risk Prioritization & Explainability Schemas
class RiskPrioritizationItem(BaseModel):
    priority: int
    vulnerability_id: int
    cve: str
    title: str
    severity: str
    cvss_score: float
    asset_id: int
    asset_hostname: str
    asset_criticality: str
    threatpath_risk_score: float
    affected_attack_paths_count: int
    critical_targets_reachable: List[str]
    remediation: str
    estimated_risk_reduction: float
    why_high_risk: List[str]

class RiskSummaryResponse(BaseModel):
    overall_environment_risk: float
    risk_level: str
    critical_attack_paths_count: int
    high_risk_vulnerabilities_count: int
    critical_assets_count: int
    top_remediation_actions: List[RiskPrioritizationItem]

# What-If Simulation Schemas
class SimulationRequest(BaseModel):
    action_type: str  # "Patch Vulnerability", "Remove Relationship", "Enable MFA", "Segment Network"
    target_vulnerability_id: Optional[int] = None
    target_relationship_id: Optional[int] = None
    target_asset_id: Optional[int] = None

class SimulationResponse(BaseModel):
    action_type: str
    initial_risk_score: float
    simulated_risk_score: float
    risk_reduction_points: float
    risk_reduction_percentage: float
    initial_critical_paths: int
    simulated_critical_paths: int
    paths_eliminated: int
    estimated_cost: str
    roi_score: float
    status: str
    summary: str
    affected_paths_before: List[Dict[str, Any]]
    affected_paths_after: List[Dict[str, Any]]

# Dashboard Schemas
class DashboardMetricsResponse(BaseModel):
    total_assets: int
    open_vulnerabilities: int
    critical_vulnerabilities: int
    critical_assets: int
    total_attack_paths: int
    high_risk_paths: int
    overall_risk_score: float
    vulnerabilities_by_severity: Dict[str, int]
    assets_by_criticality: Dict[str, int]
    top_risky_assets: List[Dict[str, Any]]
    top_recommendations: List[Dict[str, Any]]
    recent_incidents: List[Dict[str, Any]]

# Audit Log Schema
class AuditLogResponse(BaseModel):
    id: int
    timestamp: datetime.datetime
    username: str
    user_role: str
    action: str
    target_type: str
    target_id: Optional[str]
    details: str
    risk_delta: Optional[float]

    class Config:
        from_attributes = True

# Report Generation Request
class ReportGenerationRequest(BaseModel):
    format: str = "pdf"  # "pdf" or "json"
    title: str = "ThreatPath Security Assessment & Risk Prioritization Report"
    include_remediation: bool = True
    include_mitre: bool = True
