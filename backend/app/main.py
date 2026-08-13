import sys
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.database import engine, Base, SessionLocal
from app.api import (
    auth, assets, vulnerabilities, relationships,
    attack_paths, risk, simulation, mitre, dashboard, audit_logs, reports
)

# Initialize database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="ThreatPath: Graph-Based Attack Path Analysis & Risk Prioritization Platform API"
)

# Enable CORS for frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include Routers under primary prefix (/api/v1) and fallback prefix (/api)
for prefix in [settings.API_V1_STR, "/api"]:
    app.include_router(auth.router, prefix=prefix)
    app.include_router(assets.router, prefix=prefix)
    app.include_router(vulnerabilities.router, prefix=prefix)
    app.include_router(relationships.router, prefix=prefix)
    app.include_router(attack_paths.router, prefix=prefix)
    app.include_router(risk.router, prefix=prefix)
    app.include_router(simulation.router, prefix=prefix)
    app.include_router(mitre.router, prefix=prefix)
    app.include_router(dashboard.router, prefix=prefix)
    app.include_router(audit_logs.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)

@app.on_event("startup")
def startup_event():
    """
    Checks if database contains seeded enterprise data; populates if empty.
    """
    db = SessionLocal()
    try:
        from app.models.domain import Asset
        if db.query(Asset).count() == 0:
            from app.seed.seeder import seed_database
            seed_database(db)
    except Exception as e:
        print(f"[ThreatPath Startup] Seed check info: {e}")
    finally:
        db.close()

@app.get("/")
def root():
    return {
        "name": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "status": "online",
        "documentation": "/docs"
    }
