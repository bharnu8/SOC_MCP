"""
Configuration module for Security SOC MCP Server.
Loads settings from environment variables with validation.
"""
from typing import Optional
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore"
    )

    # Database
    database_url: str = Field(
        default="sqlite+aiosqlite:///./soc_db.sqlite",
        description="Database connection URL"
    )

    # Redis
    redis_url: str = Field(
        default="redis://localhost:6379/0",
        description="Redis connection URL"
    )
    redis_password: Optional[str] = Field(default=None, description="Redis password")
    allow_redis_unavailable: bool = Field(
        default=True,
        description="Allow server to start if Redis is unavailable"
    )

    # Azure OpenAI
    azure_openai_endpoint: str = Field(
        default="",
        description="Azure OpenAI endpoint URL"
    )
    azure_openai_api_key: str = Field(
        default="",
        description="Azure OpenAI API key"
    )
    azure_openai_api_version: str = Field(
        default="2024-02-15-preview",
        description="Azure OpenAI API version"
    )
    azure_openai_deployment_name: str = Field(
        default="gpt-4",
        description="Azure OpenAI deployment name"
    )

    # Security
    secret_key: str = Field(
        default="dev-secret-key-change-in-production-min-32-chars",
        description="Secret key for JWT tokens",
        min_length=32
    )
    approval_token_secret: str = Field(
        default="dev-approval-secret-change-in-production",
        description="Secret for approval tokens",
        min_length=32
    )

    # Rate Limiting
    rate_limit_per_minute: int = Field(default=60, ge=1, le=10000)
    rate_limit_per_hour: int = Field(default=1000, ge=1, le=100000)

    # Server
    host: str = Field(default="127.0.0.1", description="Server host")
    port: int = Field(default=8000, ge=1, le=65535, description="Server port")
    log_level: str = Field(default="INFO", description="Logging level")
    log_to_file: bool = Field(default=True, description="Write logs to file")
    log_file: str = Field(default="logs/soc_mcp.log", description="Log file path")
    environment: str = Field(default="development", description="Environment name")

    # Multi-tenancy
    enable_multi_tenant: bool = Field(default=True, description="Enable multi-tenancy")

    # Metrics
    enable_metrics: bool = Field(default=True, description="Enable Prometheus metrics")
    metrics_port: int = Field(default=9090, ge=1, le=65535)

    # Circuit Breaker
    circuit_breaker_failure_threshold: int = Field(default=5, ge=1, le=100)
    circuit_breaker_recovery_timeout: int = Field(default=60, ge=1, le=3600)

    # Mock Data
    generate_mock_data: bool = Field(default=True, description="Generate mock data on startup")
    generate_mock_data_async: bool = Field(
        default=False,
        description="Load mock data asynchronously on startup"
    )
    mock_events_count: int = Field(default=50000, ge=1000, le=1000000)
    mock_attack_scenarios: int = Field(default=3, ge=1, le=10)

    # Correlation Persistence
    persist_correlations: bool = Field(
        default=True,
        description="Persist correlation edges to the database"
    )

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Validate log level is valid."""
        valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        v_upper = v.upper()
        if v_upper not in valid_levels:
            raise ValueError(f"log_level must be one of {valid_levels}")
        return v_upper

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        """Validate environment name."""
        valid_envs = ["development", "staging", "production"]
        v_lower = v.lower()
        if v_lower not in valid_envs:
            raise ValueError(f"environment must be one of {valid_envs}")
        return v_lower


# Global settings instance
settings = Settings()