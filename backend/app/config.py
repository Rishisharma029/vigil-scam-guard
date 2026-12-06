from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"
DATA_DIR = BASE_DIR / "data"


class Settings(BaseSettings):
    app_name: str = "Vigil Scam Intelligence"
    database_path: Path = DATA_DIR / "vigil.db"
    model_artifact_path: Path = ARTIFACTS_DIR / "vigil_models.joblib"
    metrics_artifact_path: Path = ARTIFACTS_DIR / "model_metrics.json"
    gemini_api_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    ollama_base_url: str = "http://localhost:11434"
    default_llm_provider: str = "auto"
    default_llm_model: str = ""
    http_timeout_seconds: float = 6.0
    max_fetch_bytes: int = 512_000

    model_config = SettingsConfigDict(
        env_prefix="VIGIL_",
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
DATA_DIR.mkdir(parents=True, exist_ok=True)
