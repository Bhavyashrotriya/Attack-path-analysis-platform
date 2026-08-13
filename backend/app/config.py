import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    PROJECT_NAME: str = "ThreatPath"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    SECRET_KEY: str = "threatpath_super_secret_jwt_key_2026_cybersecurity_platform_987654321"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours
    
    # SQLite default fallback for easy 1-command startup; overridden by Postgres in Docker
    DATABASE_URL: str = "sqlite:///./threatpath.db"

    class Config:
        case_sensitive = True
        env_file = ".env"

settings = Settings()
