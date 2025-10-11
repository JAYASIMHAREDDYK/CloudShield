CREATE TABLE operator_account (
    email varchar(254) PRIMARY KEY,
    password_hash varchar(72) NOT NULL,
    role varchar(16) NOT NULL CHECK (role IN ('ADMIN','ANALYST','VIEWER')),
    enabled boolean NOT NULL
);
CREATE TABLE security_policy (
    id integer PRIMARY KEY CHECK (id = 1),
    revision bigint NOT NULL,
    document text NOT NULL
);
CREATE TABLE security_event (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    ip varchar(45) NOT NULL,
    endpoint varchar(128) NOT NULL,
    method varchar(12) NOT NULL,
    category varchar(80) NOT NULL,
    score integer NOT NULL CHECK (score BETWEEN 0 AND 100),
    severity varchar(12) NOT NULL,
    rules varchar(2048) NOT NULL,
    action varchar(16) NOT NULL,
    status integer NOT NULL,
    latency_ms bigint NOT NULL,
    inspection_micros bigint NOT NULL,
    bot varchar(16) NOT NULL,
    reasons text NOT NULL
);
CREATE INDEX security_event_recency ON security_event (occurred_at DESC, id DESC);
CREATE INDEX security_event_auth ON security_event (occurred_at DESC) WHERE status = 401;
CREATE INDEX security_event_incidents ON security_event (occurred_at DESC) WHERE action <> 'ALLOW';
CREATE TABLE api_key (
    id uuid PRIMARY KEY,
    label varchar(80) NOT NULL,
    digest varchar(64) NOT NULL UNIQUE,
    created_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE TABLE ip_block (
    id uuid PRIMARY KEY,
    ip varchar(45) NOT NULL,
    reason varchar(200) NOT NULL,
    source varchar(12) NOT NULL,
    started_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    released_at timestamptz
);
CREATE INDEX ip_block_history ON ip_block (ip, started_at DESC);
CREATE TABLE audit_entry (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    actor varchar(254) NOT NULL,
    operation varchar(50) NOT NULL,
    resource varchar(120) NOT NULL
);
CREATE TABLE notification (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    event_id uuid NOT NULL,
    severity varchar(12) NOT NULL,
    message varchar(180) NOT NULL,
    read_at timestamptz,
    delivery varchar(16) NOT NULL
);
CREATE INDEX alert_recency ON notification (occurred_at DESC);
