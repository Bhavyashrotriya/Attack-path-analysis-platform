export type AssetType = 
  | 'Web Server'
  | 'Application Server'
  | 'Database'
  | 'Employee Workstation'
  | 'Admin Workstation'
  | 'Domain Controller'
  | 'Cloud Resource'
  | 'API Server'
  | 'Network Device'
  | 'Storage Server';

export type CriticalityLevel = 'Low' | 'Medium' | 'High' | 'Critical';
export type SeverityLevel = 'Low' | 'Medium' | 'High' | 'Critical';
export type VulnerabilityStatus = 'Open' | 'In Progress' | 'Mitigated' | 'Accepted' | 'Resolved';
export type UserRole = 'Admin' | 'Security Analyst' | 'Viewer';

export interface User {
  id: number;
  username: string;
  email: string;
  role: UserRole;
}

export interface Asset {
  id: number;
  hostname: string;
  name: string;
  ip_address: string;
  asset_type: AssetType;
  operating_system: string;
  environment: string;
  owner: string;
  department: string;
  criticality: CriticalityLevel;
  exposure: string;
  description?: string;
  tags?: string;
  is_critical?: boolean;
  vulnerability_count?: number;
  highest_severity?: SeverityLevel;
  created_at: string;
  updated_at: string;
}

export interface Vulnerability {
  id: number;
  vulnerability_id: string;
  cve: string;
  title: string;
  description: string;
  asset_id: number;
  asset_name?: string;
  asset_hostname?: string;
  severity: SeverityLevel;
  cvss_score: number;
  exploitability: string;
  privileges_required: string;
  user_interaction: string;
  attack_vector: string;
  impact: string;
  remediation: string;
  status: VulnerabilityStatus;
  threatpath_priority?: number;
  why_high_risk?: string;
  discovered_at: string;
}

export interface Relationship {
  id: number;
  source_asset_id: number;
  destination_asset_id: number;
  relationship_type: string;
  trust_level: string;
  network_access: string;
  authentication_required: boolean;
  privilege_required: string;
  risk_weight: number;
  source_hostname?: string;
  destination_hostname?: string;
}

export interface AttackPathNode {
  id?: number;
  attack_path_id?: number;
  step_number: number;
  asset_id: number;
  asset_name: string;
  asset_type: string;
  vulnerability_id?: number;
  vulnerability_cve?: string;
  action_description?: string;
}

export interface AttackPathEdge {
  id?: number;
  attack_path_id?: number;
  source_asset_id: number;
  destination_asset_id: number;
  relationship_type: string;
}

export interface AttackPath {
  id: number;
  path_identifier: string;
  entry_point_asset_id: number;
  target_asset_id: number;
  entry_point_name: string;
  target_name: string;
  path_nodes: AttackPathNode[];
  path_edges: AttackPathEdge[];
  vulnerabilities_used: string[];
  techniques: string[];
  path_length: number;
  exploitability_score: number;
  impact_score: number;
  risk_score: number;
  severity: SeverityLevel;
  status: string;
  explanation: string;
  created_at: string;
}

export interface MitreTechnique {
  id: number;
  technique_id: string;
  name: string;
  tactic: string;
  description: string;
  mitigation?: string;
  detection?: string;
  associated_attack_paths_count?: number;
}

export interface RiskPriorityItem {
  vulnerability_id: number;
  cve: string;
  title: string;
  asset_id: number;
  asset_name: string;
  asset_type: string;
  severity: SeverityLevel;
  cvss_score: number;
  threatpath_risk_score: number;
  affected_critical_assets_count: number;
  associated_attack_paths_count: number;
  remediation: string;
  why_high_risk: string[];
}

export interface DashboardStats {
  total_assets: number;
  open_vulnerabilities: number;
  critical_vulnerabilities: number;
  critical_assets: number;
  total_attack_paths: number;
  high_risk_attack_paths: number;
  average_risk_score: number;
  risk_distribution: Record<string, number>;
  vulnerabilities_by_severity: Record<string, number>;
  assets_by_criticality: Record<string, number>;
  top_risky_assets: Array<{
    id: number;
    hostname: string;
    name: string;
    criticality: string;
    vulnerability_count: number;
    risk_score: number;
  }>;
  recent_findings: Array<{
    id: number;
    cve: string;
    title: string;
    severity: string;
    asset_name: string;
    discovered_at: string;
  }>;
  top_recommendations: Array<{
    id: number;
    vulnerability_id: number;
    cve: string;
    asset_name: string;
    title: string;
    threatpath_risk_score: number;
    remediation: string;
  }>;
}

export interface SimulationRequest {
  control_type: 'patch_vulnerability' | 'disable_account' | 'remove_relationship' | 'enable_mfa' | 'segment_network';
  target_vulnerability_id?: number;
  target_relationship_id?: number;
  target_asset_id?: number;
  estimated_cost?: 'Low' | 'Medium' | 'High';
}

export interface SimulationResult {
  simulation_id: string;
  control_applied: string;
  before_metrics: {
    total_attack_paths: number;
    high_risk_paths: number;
    max_risk_score: number;
    avg_risk_score: number;
  };
  after_metrics: {
    total_attack_paths: number;
    high_risk_paths: number;
    max_risk_score: number;
    avg_risk_score: number;
  };
  risk_reduction_points: number;
  risk_reduction_percentage: number;
  estimated_cost: string;
  roi_score: number;
  status_summary: string;
  impacted_attack_paths: string[];
}

export interface SecurityReport {
  generated_at: string;
  executive_summary: string;
  environment_overview: {
    total_assets: number;
    critical_assets: number;
    total_vulnerabilities: number;
    total_attack_paths: number;
    overall_posture_score: number;
  };
  top_risk_priorities: RiskPriorityItem[];
  top_attack_paths: AttackPath[];
  recommended_actions: string[];
}

export interface AuditLog {
  id: number;
  user_username: string;
  action: string;
  entity_type: string;
  entity_id?: string;
  details: string;
  timestamp: string;
}
