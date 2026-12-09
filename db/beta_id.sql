BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS middle_name text;

CREATE SCHEMA IF NOT EXISTS beta_web;
CREATE TABLE IF NOT EXISTS beta_web.telegram_handoffs (
    code_hash BYTEA PRIMARY KEY,
    profile_id INTEGER NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '10 minutes')
);
CREATE INDEX IF NOT EXISTS telegram_handoffs_expires_idx
    ON beta_web.telegram_handoffs (expires_at);

GRANT USAGE ON SCHEMA public, beta_web TO beta_web;
GRANT SELECT (id, email, password_hash, telegram_id),
    INSERT (email, login, password_hash, created_at), UPDATE (telegram_id)
    ON public.users TO beta_web;
GRANT SELECT (user_id, first_name, last_name, middle_name),
    INSERT (user_id, first_name, last_name, middle_name),
    UPDATE (first_name, last_name, middle_name) ON public.profiles TO beta_web;
GRANT USAGE ON SEQUENCE public.users_id_seq, public.profiles_id_seq TO beta_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON beta_web.telegram_handoffs TO beta_web;
COMMIT;
