import datetime
from sqlalchemy import Column, Integer, String, Float, Boolean, Text, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from app.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, default="Security Analyst")  # Admin, Security Analyst, Viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=False)
    ip_address = Column(String, nullable=False)
    asset_type = Column(String, nullable=False)  # Web Server, App Server, Database, etc.
    os = Column(String, nullable=False)
    environment = Column(String, nullable=False)  # Production, Staging, Development, Corporate
    owner = Column(String, nullable=False)
    department = Column(String, nullable=False)
    criticality = Column(String, nullable=False)  # Low, Medium, High, Critical
    exposure = Column(String, nullable=False)     # Internal, Restricted, Internet-Facing
    is_critical_target = Column(Boolean, default=False)
    description = Column(Text, nullable=True)
    tags = Column(JSON, default=list)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    vulnerabilities = relationship("Vulnerability", back_populates="asset", cascade="all, delete-orphan")
    outgoing_relationships = relationship("Relationship", foreign_keys="[Relationship.source_asset_id]", back_populates="source_asset", cascade="all, delete-orphan")
    incoming_relationships = relationship("Relationship", foreign_keys="[Relationship.destination_asset_id]", back_populates="destination_asset", cascade="all, delete-orphan")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    vulnerability_id = Column(String, unique=True, index=True, nullable=False)
    cve = Column(String, index=True, nullable=False)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    severity = Column(String, nullable=False)  # Low, Medium, High, Critical
    cvss_score = Column(Float, nullable=False)  # 0.0 to 10.0
    exploitability = Column(String, nullable=False)  # Difficult, Moderate, Easy
    privileges_required = Column(String, nullable=False)  # None, Low, High
    user_interaction = Column(String, nullable=False)     # None, Required
    attack_vector = Column(String, nullable=False)        # Network, Adjacent, Local, Physical
    impact = Column(String, nullable=False)               # Low, Medium, High, Critical
    remediation = Column(Text, nullable=False)
    status = Column(String, default="Open")  # Open, In Progress, Mitigated, Accepted, Resolved
    discovered_at = Column(DateTime, default=datetime.datetime.utcnow)

    asset = relationship("Asset", back_populates="vulnerabilities")

class Relationship(Base):
    __tablename__ = "relationships"

    id = Column(Integer, primary_key=True, index=True)
    source_asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    destination_asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    relationship_type = Column(String, nullable=False)  # Network Access, Trust Relationship, Auth, Admin Access, Service Dep, Data Flow
    trust_level = Column(String, default="Medium")  # Low, Medium, High
    network_access = Column(String, default="Direct")  # Direct, Restricted, Firewalled
    authentication_required = Column(Boolean, default=True)
    privilege_required = Column(String, default="User")  # User, Admin, System
    risk_weight = Column(Float, default=1.0)

    source_asset = relationship("Asset", foreign_keys=[source_asset_id], back_populates="outgoing_relationships")
    destination_asset = relationship("Asset", foreign_keys=[destination_asset_id], back_populates="incoming_relationships")

class AttackPath(Base):
    __tablename__ = "attack_paths"

    id = Column(Integer, primary_key=True, index=True)
    path_id = Column(String, unique=True, index=True, nullable=False)
    entry_point_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    target_asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    path_nodes = Column(JSON, nullable=False)        # List of asset dicts/IDs in order
    path_edges = Column(JSON, nullable=False)        # List of relationship IDs
    vulnerabilities_used = Column(JSON, default=list) # List of vulnerability IDs/CVEs
    mitre_techniques = Column(JSON, default=list)    # List of MITRE IDs
    path_length = Column(Integer, nullable=False)
    exploitability_score = Column(Float, nullable=False)
    impact_score = Column(Float, nullable=False)
    risk_score = Column(Float, nullable=False)
    severity = Column(String, nullable=False)        # Low, Medium, High, Critical
    status = Column(String, default="Active")        # Active, Mitigated
    explanation = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id = Column(Integer, primary_key=True, index=True)
    technique_id = Column(String, unique=True, index=True, nullable=False)  # e.g., T1190
    name = Column(String, nullable=False)
    tactic = Column(String, nullable=False)  # Initial Access, Credential Access, Lateral Movement, etc.
    description = Column(Text, nullable=False)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    user_id = Column(Integer, nullable=True)
    username = Column(String, nullable=False)
    user_role = Column(String, nullable=False)
    action = Column(String, nullable=False)
    target_type = Column(String, nullable=False)
    target_id = Column(String, nullable=True)
    details = Column(Text, nullable=False)
    risk_delta = Column(Float, nullable=True)

class Simulation(Base):
    __tablename__ = "simulations"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    user_id = Column(Integer, nullable=True)
    action_type = Column(String, nullable=False)  # Patch Vulnerability, Remove Relationship, Enable MFA, Segment Network
    target_vulnerability_id = Column(Integer, nullable=True)
    target_relationship_id = Column(Integer, nullable=True)
    target_asset_id = Column(Integer, nullable=True)
    initial_risk_score = Column(Float, nullable=False)
    simulated_risk_score = Column(Float, nullable=False)
    risk_reduction_points = Column(Float, nullable=False)
    risk_reduction_percentage = Column(Float, nullable=False)
    estimated_cost = Column(String, default="Medium")
    roi_score = Column(Float, default=0.0)
    summary = Column(Text, nullable=False)
