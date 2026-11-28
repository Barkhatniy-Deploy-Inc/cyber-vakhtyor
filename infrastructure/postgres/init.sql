CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    last_name VARCHAR(100) NOT NULL,
    first_name VARCHAR(100) NOT NULL,
    middle_name VARCHAR(100),
    phone_number VARCHAR(32) NOT NULL UNIQUE,
    role VARCHAR(32) NOT NULL DEFAULT 'пользователь'
        CHECK (role IN ('админ', 'пользователь', 'admin', 'user')),
    email VARCHAR(255) NOT NULL UNIQUE,
    password TEXT NOT NULL,
    blocked_message TEXT,
    blocked_stage VARCHAR(32)
        CHECK (blocked_stage IS NULL OR blocked_stage IN ('алгоритм', 'нейросеть', 'algorithm', 'neural_network')),
    block_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_phone ON users (phone_number);
CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);
CREATE INDEX IF NOT EXISTS idx_users_blocked_stage ON users (blocked_stage);
