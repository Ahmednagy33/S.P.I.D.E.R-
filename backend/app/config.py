from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql://spider:change-me@localhost:5432/spider"
    redis_url: str = "redis://localhost:6379/0"
    allowed_origins: str = "http://localhost:5173"
    session_ttl_minutes: int = 60 * 8
    invite_ttl_hours: int = 48
    evidence_dir: str = "/var/lib/spider/evidence"
    upload_dir: str = "/var/lib/spider/quarantine"
    max_upload_bytes: int = 100 * 1024 * 1024
    zip_max_files: int = 20000
    zip_max_total_bytes: int = 500 * 1024 * 1024
    zip_max_ratio: int = 100
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_min_timeout_s: int = 120
    ollama_model: str = "qwen2.5:3b-instruct"
    ollama_embed_model: str = "nomic-embed-text"
    inference_lock: str = "/tmp/spider-inference.lock"
    zap_url: str = "http://127.0.0.1:8090"
    zap_api_key: str = ""
    scanner_url: str = ""
    scanner_api_key: str = ""
    nuclei_templates: str = "/opt/spider-nuclei"
    egress_proxy: bool = False  # enable once tools run on this host; default off for tests
    egress_max_requests: int = 10000
    egress_min_interval_s: float = 0.01
    sandbox_enabled: bool = False  # run katana/nmap in docker sandbox
    sandbox_network: str = "spider-egress"
    secret_key: str = "spider-dev-ephemeral-key-replace-in-prod-32b"
    chroma_dir: str = "/var/lib/spider/chroma"
    syscheck_dir: str = "/var/lib/spider/SysCheck"
    max_concurrent_per_user: int = 1
    cookie_secure: bool = True
    login_max_attempts: int = 5
    login_window_seconds: int = 300


settings = Settings()
