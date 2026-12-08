# Copyright by Fabrizio Salmi (fabrizio.salmi@gmail.com)

import re
from typing import Optional

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings

PRIMARY_KEY_NAME = "default"  # the name API_SECRET_KEY goes by
KEY_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def parse_read_keys(value: str) -> dict[str, str]:
    """Parse API_READ_KEYS, `name:key` pairs separated by commas.

    Errors point at an entry by position and never quote it: any part of a
    malformed entry may be the key."""
    keys: dict[str, str] = {}
    entries = [entry.strip() for entry in value.split(",") if entry.strip()]
    for position, entry in enumerate(entries, start=1):
        name, separator, key = entry.partition(":")
        where = f"API_READ_KEYS entry {position}"
        if not separator or not KEY_NAME.fullmatch(name):
            raise ValueError(
                f"{where} is not name:key (name: letters, digits, '.', '_', '-')"
            )
        if name == PRIMARY_KEY_NAME or name in keys:
            raise ValueError(f"{where} reuses a name")
        if key.upper().startswith("CHANGE_ME"):
            raise ValueError(f"{where} is still a placeholder")
        if len(key) < 32:
            raise ValueError(f"{where} has a key shorter than 32 characters")
        keys[name] = key
    return keys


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
    api_read_keys: str = Field(
        default="",
        description="More read keys as name:key pairs; remove one to revoke it",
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
    def _keys_are_distinct(self):
        if self.api_admin_key == self.api_secret_key:
            raise ValueError("API_ADMIN_KEY must differ from API_SECRET_KEY")
        # A key listed twice would survive the removal of one of its entries.
        read_keys = list(self.read_keys().values())
        if len(set(read_keys)) != len(read_keys):
            raise ValueError("API_READ_KEYS repeats a read key")
        if self.api_admin_key in read_keys:
            raise ValueError("API_READ_KEYS must not contain API_ADMIN_KEY")
        return self

    def read_keys(self) -> dict[str, str]:
        """Every key that may read, by name."""
        return {
            PRIMARY_KEY_NAME: self.api_secret_key,
            **parse_read_keys(self.api_read_keys),
        }
