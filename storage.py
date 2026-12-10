import hashlib
import secrets
from pathlib import Path

import psycopg
from flask import current_app
from psycopg.rows import dict_row

SCHEMA = Path(__file__).with_name("db") / "schema.sql"


def connect():
    return psycopg.connect(
        **current_app.config["DATABASE"],
        connect_timeout=4,
        row_factory=dict_row,
    )


def initialize():
    with connect() as db:
        if shared():
            db.execute("SELECT 1 FROM beta_web.telegram_handoffs LIMIT 0")
            db.execute("SELECT 1 FROM beta_web.password_resets LIMIT 0")
            if current_app.config["BETA_ID_HOME_URL"]:
                db.execute("SELECT 1 FROM beta_web.beta_id_handoffs LIMIT 0")
        else:
            db.execute(SCHEMA.read_text(encoding="utf-8"))


def shared():
    return current_app.config["BETA_ID_SHARED"]


def add_profile(fio, first_name, email, password_hash):
    with connect() as db:
        if shared():
            account = db.execute(
                """INSERT INTO public.users (email, login, password_hash, created_at)
                   VALUES (%s, %s, %s, now())
                   ON CONFLICT (email) DO NOTHING RETURNING id""",
                (email, "beta-" + secrets.token_hex(12), password_hash),
            ).fetchone()
            if account:
                save_shared_name(db, account["id"], fio)
            return account
        return db.execute(
            """INSERT INTO profiles (fio, first_name, email, password_hash)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (email) DO NOTHING RETURNING id""",
            (fio, first_name, email, password_hash),
        ).fetchone()


def credentials(email):
    with connect() as db:
        if shared():
            return db.execute(
                "SELECT id, password_hash, password_version FROM public.users WHERE email = %s", (email,)
            ).fetchone()
        return db.execute(
            "SELECT id, password_hash, password_version FROM profiles WHERE email = %s", (email,)
        ).fetchone()


def profile(profile_id):
    with connect() as db:
        if shared():
            return db.execute(
                """SELECT u.id, u.email, u.telegram_id, u.password_version, p.first_name,
                          concat_ws(' ', nullif(p.last_name, ''), nullif(p.first_name, ''),
                                    nullif(p.middle_name, '')) AS fio
                   FROM public.users u LEFT JOIN public.profiles p ON p.user_id = u.id
                   WHERE u.id = %s""",
                (profile_id,),
            ).fetchone()
        return db.execute(
            "SELECT id, fio, first_name, email, telegram_id, password_version FROM profiles WHERE id = %s",
            (profile_id,),
        ).fetchone()


def update_fio(profile_id, fio, first_name):
    with connect() as db:
        if shared():
            save_shared_name(db, profile_id, fio)
        else:
            db.execute(
                "UPDATE profiles SET fio = %s, first_name = %s WHERE id = %s",
                (fio, first_name, profile_id),
            )


def save_shared_name(db, user_id, fio):
    last_name, first_name, *middle_name = fio.split()
    db.execute(
        """INSERT INTO public.profiles (user_id, last_name, first_name, middle_name)
           VALUES (%s, %s, %s, %s)
           ON CONFLICT (user_id) DO UPDATE SET last_name = EXCLUDED.last_name,
             first_name = EXCLUDED.first_name, middle_name = EXCLUDED.middle_name""",
        (user_id, last_name, first_name, " ".join(middle_name) or None),
    )


def code_hash(code):
    return hashlib.sha256(code.encode("ascii")).digest()


def issue_beta_id_handoff(account_id, password_version):
    code = secrets.token_urlsafe(32)
    with connect() as db:
        db.execute("DELETE FROM beta_web.beta_id_handoffs WHERE expires_at <= now()")
        db.execute(
            """INSERT INTO beta_web.beta_id_handoffs (code_hash, account_id, password_version)
               VALUES (%s, %s, %s)""",
            (code_hash(code), account_id, password_version),
        )
    return code


def password_reset_tables():
    return ("public.users", "beta_web.password_resets") if shared() else ("profiles", "password_resets")


def issue_password_reset(email):
    token = secrets.token_urlsafe(32)
    accounts, resets = password_reset_tables()
    with connect() as db:
        account = db.execute(
            f"""INSERT INTO {resets} AS existing (account_id, token_hash)
                SELECT id, %s FROM {accounts} WHERE email = %s AND password_hash IS NOT NULL
                ON CONFLICT (account_id) DO UPDATE SET token_hash = EXCLUDED.token_hash,
                    requested_at = EXCLUDED.requested_at, expires_at = EXCLUDED.expires_at
                WHERE existing.requested_at <= now() - interval '2 minutes'
                RETURNING account_id""",
            (code_hash(token), email),
        ).fetchone()
    return token if account else None


def password_reset_active(token):
    _, resets = password_reset_tables()
    with connect() as db:
        return db.execute(
            f"SELECT 1 FROM {resets} WHERE token_hash = %s AND expires_at > now()",
            (code_hash(token),),
        ).fetchone() is not None


def replace_password(token, password_hash):
    accounts, resets = password_reset_tables()
    with connect() as db:
        return db.execute(
            f"""WITH claimed AS (
                    DELETE FROM {resets} WHERE token_hash = %s AND expires_at > now() RETURNING account_id
                )
                UPDATE {accounts} AS account
                SET password_hash = %s, password_version = account.password_version + 1
                FROM claimed WHERE account.id = claimed.account_id RETURNING account.email""",
            (code_hash(token), password_hash),
        ).fetchone()


def handoff_table():
    return "beta_web.telegram_handoffs" if shared() else "telegram_handoffs"


def issue_handoff(profile_id):
    code = secrets.token_urlsafe(24)
    table = handoff_table()
    with connect() as db:
        db.execute(f"DELETE FROM {table} WHERE expires_at <= now()")
        db.execute(
            f"INSERT INTO {table} (code_hash, profile_id) VALUES (%s, %s)",
            (code_hash(code), profile_id),
        )
    return code


def redeem_handoff(code, telegram_id):
    digest = code_hash(code)
    table = handoff_table()
    if shared():
        account_query = """SELECT p.first_name, u.telegram_id
                           FROM public.users u JOIN public.profiles p ON p.user_id = u.id
                           WHERE u.id = %s FOR UPDATE OF u"""
        link_query = "UPDATE public.users SET telegram_id = %s WHERE id = %s"
    else:
        account_query = "SELECT first_name, telegram_id FROM profiles WHERE id = %s FOR UPDATE"
        link_query = "UPDATE profiles SET telegram_id = %s WHERE id = %s"
    try:
        with connect() as db:
            handoff = db.execute(
                f"""SELECT profile_id FROM {table}
                    WHERE code_hash = %s AND expires_at > now() FOR UPDATE""",
                (digest,),
            ).fetchone()
            if handoff is None:
                return None

            account = db.execute(account_query, (handoff["profile_id"],)).fetchone()
            if not account or not account["first_name"] or account["telegram_id"] not in (None, telegram_id):
                return None

            if account["telegram_id"] is None:
                db.execute(link_query, (telegram_id, handoff["profile_id"]))
            db.execute(f"DELETE FROM {table} WHERE code_hash = %s", (digest,))
            return account["first_name"]
    except psycopg.errors.UniqueViolation:
        return None
