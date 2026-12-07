# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)

from typing import Optional

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Validated configuration for the ASN Risk API service."""

    # PostgreSQL
    # min_length is what makes the README's "required credentials fail-fast"
    # claim true: docker compose substitutes an unset variable with an EMPTY
    # string, which satisfies a bare required str and defers the failure to the
    # first query. A length floor turns that back into a startup error.
    postgres_user: str = Field(..., min_length=1, description="PostgreSQL username")
    postgres_password: str = Field(..., min_length=1, description="PostgreSQL password")
    postgres_db: str = Field(default="asn_registry", description="PostgreSQL database")
    db_meta_host: str = Field(default="db-metadata", description="PostgreSQL host")

    # ClickHouse
    db_ts_host: str = Field(default="db-timeseries", description="ClickHouse host")
    clickhouse_user: str = Field(default="default", description="ClickHouse user")
    clickhouse_password: str = Field(default="", description="ClickHouse password")

    # Redis
    redis_host: str = Field(default="broker-cache", description="Redis host")

    # API
    api_secret_key: str = Field(
        ...,
        min_length=32,
        description="API authentication key (minimum 32 characters)",
    )
    api_admin_key: Optional[str] = Field(
        default=None,
        min_length=32,
        description="Key for whitelist changes; unset means they are refused",
    )
    cache_ttl: int = Field(
        default=60, ge=0, le=3600, description="Cache TTL in seconds"
    )
    api_rate_limit: int = Field(
        default=100, ge=1, le=10000, description="Requests per minute per IP"
    )
    cors_origins: str = Field(
        default="http://localhost:3000",
        description="Comma-separated CORS origins",
    )

    # Logging
    log_level: str = Field(default="INFO", description="Log level")
    log_format: str = Field(default="json", description="Log format: json or text")

    # Pool
    db_pool_size: int = Field(default=20, ge=1, le=100)
    db_max_overflow: int = Field(default=10, ge=0, le=50)

    # hide_input_in_errors: a validation error is printed at startup, and by
    # default it quotes the rejected value, which here is a secret.
    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "extra": "ignore",
        "hide_input_in_errors": True,
    }

    @field_validator("api_admin_key", mode="before")
    @classmethod
    def _empty_admin_key_is_unset(cls, value):
        # docker compose substitutes an unset variable with an empty string.
        return value or None

    @field_validator(
        "postgres_password", "clickhouse_password", "api_secret_key", "api_admin_key"
    )
    @classmethod
    def _reject_placeholder(cls, value):
        if value and value.upper().startswith("CHANGE_ME"):
            raise ValueError(
                "still the placeholder from .env.example (run `make secrets`)"
            )
        return value

    @model_validator(mode="after")
    def _admin_key_is_distinct(self):
        if self.api_admin_key == self.api_secret_key:
            raise ValueError("API_ADMIN_KEY must differ from API_SECRET_KEY")
        return self
