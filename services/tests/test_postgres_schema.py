from pathlib import Path


def test_postgres_init_sql_and_compose_contract():
    root = Path(__file__).parents[2]
    sql = (root / "infrastructure" / "postgres" / "init.sql").read_text(
        encoding="utf-8"
    )
    for table in ("accounts", "account_sessions", "audit_events", "audit_payloads"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql
    for col in (
        "first_name",
        "middle_name",
        "last_name",
        "email_normalized",
        "phone_e164",
        "password_hash",
        "must_change_password",
        "temporary_password_expires_at",
        "token_hash",
        "client_ip INET",
        "terminal_stage",
        "detector",
        "reason_code",
        "payload_expires_at",
        "encryption_key_id",
        "ciphertext",
    ):
        assert col in sql
    assert "role IN ('user', 'admin')" in sql
    assert "blocked_message TEXT" not in sql
    assert "password TEXT" not in sql
    assert "REVOKE ALL ON audit_payloads FROM PUBLIC" in sql
    assert "accounts_email_normalized_unique" in sql
    assert "accounts_phone_e164_unique" in sql
    assert "password_hash TEXT NOT NULL" in sql
    assert "password TEXT" not in sql
    assert "blocked_message" not in sql
    assert "token_hash BYTEA NOT NULL UNIQUE" in sql
    assert "CREATE INDEX IF NOT EXISTS idx_audit_events_payload_expiry" in sql
    assert "payload_expires_at TIMESTAMPTZ NOT NULL" in sql
    assert "ON DELETE CASCADE" in sql
    assert "ciphertext BYTEA NOT NULL" in sql
    assert "REVOKE ALL ON audit_payloads FROM PUBLIC" in sql

    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "postgres:" in compose and "postgres-data:" in compose
    assert "init.sql" in compose and 'profiles: ["accounts"]' in compose
    assert "accounts_db:" in compose and "internal: true" in compose
    assert "POSTGRES_PASSWORD=local-only-change-me" in (
        root / ".env.example"
    ).read_text(encoding="utf-8")
