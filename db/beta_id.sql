BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS middle_name text;
ALTER TABLE public.users ADD COLUMN IF NOT EXISTS password_version INTEGER NOT NULL DEFAULT 0;

CREATE SCHEMA IF NOT EXISTS beta_web;
CREATE TABLE IF NOT EXISTS beta_web.telegram_handoffs (
    code_hash BYTEA PRIMARY KEY,
    profile_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '10 minutes')
);
CREATE INDEX IF NOT EXISTS telegram_handoffs_expires_idx
    ON beta_web.telegram_handoffs (expires_at);

CREATE TABLE IF NOT EXISTS beta_web.password_resets (
    account_id INTEGER PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '30 minutes')
);

CREATE TABLE IF NOT EXISTS beta_web.beta_id_handoffs (
    code_hash BYTEA PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    password_version INTEGER NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '1 minute')
);
CREATE INDEX IF NOT EXISTS beta_id_handoffs_expires_idx
    ON beta_web.beta_id_handoffs (expires_at);

GRANT USAGE ON SCHEMA public, beta_web TO beta_web;
GRANT SELECT (id, email, password_hash, telegram_id, password_version),
    INSERT (email, login, password_hash, created_at), UPDATE (telegram_id, password_hash, password_version)
    ON public.users TO beta_web;
GRANT SELECT (user_id, first_name, last_name, middle_name),
    INSERT (user_id, first_name, last_name, middle_name),
    UPDATE (first_name, last_name, middle_name) ON public.profiles TO beta_web;
GRANT USAGE ON SEQUENCE public.users_id_seq, public.profiles_id_seq TO beta_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON beta_web.telegram_handoffs TO beta_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON beta_web.password_resets TO beta_web;
GRANT SELECT, INSERT, DELETE ON beta_web.beta_id_handoffs TO beta_web;
GRANT USAGE ON SCHEMA beta_web TO beta_user;
GRANT SELECT, DELETE ON beta_web.beta_id_handoffs TO beta_user;
COMMIT;
