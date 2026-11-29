-- Foundation schema for account authentication and searchable audit.
-- Runtime integration, encryption-key management and purge workers are tracked
-- separately; this schema stores only password hashes and opaque ciphertext.

CREATE TABLE IF NOT EXISTS accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    first_name VARCHAR(100) NOT NULL,
    middle_name VARCHAR(100),
    last_name VARCHAR(100) NOT NULL,
    email VARCHAR(254) NOT NULL,
    email_normalized VARCHAR(254) GENERATED ALWAYS AS (lower(btrim(email))) STORED,
    phone_e164 VARCHAR(16) NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(16) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    status VARCHAR(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked')),
    must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
    temporary_password_expires_at TIMESTAMPTZ,
    failed_login_count INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    locked_until TIMESTAMPTZ,
    token_version BIGINT NOT NULL DEFAULT 1 CHECK (token_version > 0),
    created_by UUID REFERENCES accounts(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at TIMESTAMPTZ,
    CONSTRAINT accounts_email_normalized_unique UNIQUE (email_normalized),
    CONSTRAINT accounts_phone_e164_unique UNIQUE (phone_e164),
    CONSTRAINT accounts_email_not_blank CHECK (email_normalized <> ''),
    CONSTRAINT accounts_phone_e164_format CHECK (phone_e164 ~ '^\+[1-9][0-9]{7,14}$'),
    CONSTRAINT accounts_temporary_expiry_required CHECK (
        must_change_password = FALSE OR temporary_password_expires_at IS NOT NULL
    )
);

CREATE TABLE IF NOT EXISTS account_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    user_agent VARCHAR(512),
    CONSTRAINT account_sessions_expiry_after_creation CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_account_sessions_account_active
    ON account_sessions (account_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    request_id VARCHAR(128) NOT NULL,
    account_id UUID REFERENCES accounts(id) ON DELETE SET NULL,
    user_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    client_ip INET,
    method VARCHAR(10) NOT NULL,
    route VARCHAR(128) NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    response_status SMALLINT CHECK (response_status BETWEEN 100 AND 599),
    security_action VARCHAR(16) NOT NULL CHECK (
        security_action IN ('allow', 'block', 'mask', 'rate_limit', 'audit', 'error')
    ),
    terminal_stage VARCHAR(24),
    detector VARCHAR(64),
    rule_id VARCHAR(96),
    reason_code VARCHAR(96),
    decision_details JSONB NOT NULL DEFAULT '[]'::jsonb,
    stage_timings JSONB NOT NULL DEFAULT '[]'::jsonb,
    policy_profile VARCHAR(64),
    policy_version BIGINT,
    cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
    degraded BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    payload_expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_received_id
    ON audit_events (received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_account_received
    ON audit_events (account_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_ip_received
    ON audit_events (client_ip, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_action_received
    ON audit_events (security_action, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_stage_detector
    ON audit_events (terminal_stage, detector, reason_code, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_request_id
    ON audit_events (request_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_payload_expiry
    ON audit_events (payload_expires_at);

CREATE TABLE IF NOT EXISTS audit_payloads (
    event_id UUID PRIMARY KEY REFERENCES audit_events(event_id) ON DELETE CASCADE,
    encryption_key_id VARCHAR(128) NOT NULL,
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    payload_sha256 BYTEA NOT NULL CHECK (octet_length(payload_sha256) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- This is defence in depth only: runtime must use a restricted DB role and
-- Admin-only service authorization before decrypting audit payloads.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM PUBLIC;
REVOKE ALL ON audit_payloads FROM PUBLIC;
