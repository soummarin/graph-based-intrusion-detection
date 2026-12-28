"""Environment-based settings. Nothing secret has a usable default."""
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", env_prefix="GG_", extra="ignore")

    database_url: str = "postgresql+psycopg://graphguard@localhost:5432/graphguard"
    secret_key: str = ""
    token_minutes: int = 480
    storage_dir: Path = ROOT / "storage"
    artifacts_dir: Path = ROOT / "artifacts"
    results_dir: Path = ROOT / "results"
    max_upload_mb: int = 300
    max_rows: int = 1_000_000
    max_flagged_records: int = 5000
    embedded_worker: bool = True
    cors_origins: list[str] = ["http://localhost:5173"]
    window_seconds: int = 60
    login_attempts_per_minute: int = 10

    def key(self) -> str:
        """Use GG_SECRET_KEY, or create a private random key on first start."""
        if self.secret_key:
            return self.secret_key
        path = self.storage_dir / ".secret_key"
        if not path.exists():
            self.storage_dir.mkdir(parents=True, exist_ok=True)
            path.write_text(secrets.token_urlsafe(48))
            path.chmod(0o600)
        return path.read_text()


@lru_cache
def get_settings() -> Settings:
    return Settings()
