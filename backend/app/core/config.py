import logging
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("wirehook.config")


class Settings(BaseSettings):
    APP_NAME: str = "WireHook AI"
    VIRUSTOTAL_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    LLM_API_KEY: Optional[str] = None
    MAX_UPLOAD_SIZE_MB: int = 50
    CORS_ORIGINS: list[str] = ["http://localhost:5173"]

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def validate_keys(self) -> None:
        placeholders = {"", "your_vt_key_here", "your_abuseipdb_key_here", "your_llm_key_here"}
        if not self.VIRUSTOTAL_API_KEY or self.VIRUSTOTAL_API_KEY in placeholders:
            logger.warning("VIRUSTOTAL_API_KEY is not configured. VirusTotal lookups will be skipped.")
        if not self.ABUSEIPDB_API_KEY or self.ABUSEIPDB_API_KEY in placeholders:
            logger.warning("ABUSEIPDB_API_KEY is not configured. AbuseIPDB lookups will be skipped.")
        if not self.LLM_API_KEY or self.LLM_API_KEY in placeholders:
            logger.warning("LLM_API_KEY is not configured. AI synthesis will run in fallback mode.")


settings = Settings()