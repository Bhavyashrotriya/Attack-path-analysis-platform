import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import networkx as nx

from app.main import app
from app.database import Base, get_db
from app.models.domain import User, Asset, Vulnerability, Relationship
from app.graph_engine.attack_graph import AttackGraphEngine
from app.risk_engine.threatpath_model import ThreatPathRiskModel
from app.services.simulation_service import WhatIfSimulationService
from app.seed.seeder import seed_database

# Create in-memory SQLite test database
SQLALCHEMY_DATABASE_URL = "sqlite:///./test_threatpath.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def override_get_db():
    try:
        db = TestingSessionLocal()
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)

@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    if db.query(Asset).count() == 0:
        seed_database(db)
    yield
    db.close()

def test_risk_formula_calculation():
    score = ThreatPathRiskModel.calculate_vulnerability_risk(
        cvss=9.8, severity="Critical", exploitability="Easy", asset_criticality="Critical", asset_exposure="Internet-Facing"
    )
    assert score >= 80.0
    assert score <= 100.0

def test_graph_algorithm_reachability():
    db = TestingSessionLocal()
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).all()
    relationships = db.query(Relationship).all()

    engine = AttackGraphEngine()
    engine.build_graph(assets, vulns, relationships)
    
    web_asset = db.query(Asset).filter(Asset.hostname == "WEB-PROD-01").first()
    reachability = engine.find_bfs_reachability(web_asset.id)
    assert len(reachability) > 0

    paths = engine.enumerate_all_attack_paths(max_paths=10)
    assert len(paths) > 0

def test_what_if_simulation_sandbox():
    db = TestingSessionLocal()
    vuln = db.query(Vulnerability).filter(Vulnerability.cve == "CVE-2023-34362").first()
    assert vuln is not None

    result = WhatIfSimulationService.run_simulation(
        db, action_type="Patch Vulnerability", target_vulnerability_id=vuln.id
    )
    assert result["initial_risk_score"] >= result["simulated_risk_score"]
    assert "risk_reduction_percentage" in result
    assert "roi_score" in result

def test_api_auth_and_login():
    response = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["user"]["username"] == "admin"

def test_api_dashboard_metrics():
    login_resp = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = client.get("/api/dashboard/metrics", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["total_assets"] >= 15
    assert data["total_attack_paths"] >= 1

def test_api_risk_prioritization():
    login_resp = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = client.get("/api/risk/prioritization", headers=headers)
    assert response.status_code == 200
    items = response.json()
    assert len(items) > 0
    assert "threatpath_risk_score" in items[0]
    assert "why_high_risk" in items[0]
