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
        db.execute(SCHEMA.read_text(encoding="utf-8"))


def add_profile(fio, first_name, email, password_hash):
    with connect() as db:
        return db.execute(
            """INSERT INTO profiles (fio, first_name, email, password_hash)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (email) DO NOTHING RETURNING id""",
            (fio, first_name, email, password_hash),
        ).fetchone()


def credentials(email):
    with connect() as db:
        return db.execute(
            "SELECT id, password_hash FROM profiles WHERE email = %s", (email,)
        ).fetchone()


def profile(profile_id):
    with connect() as db:
        return db.execute(
            "SELECT id, fio, first_name, email, telegram_id FROM profiles WHERE id = %s",
            (profile_id,),
        ).fetchone()


def update_fio(profile_id, fio, first_name):
    with connect() as db:
        db.execute(
            "UPDATE profiles SET fio = %s, first_name = %s WHERE id = %s",
            (fio, first_name, profile_id),
        )


def code_hash(code):
    return hashlib.sha256(code.encode("ascii")).digest()


def issue_handoff(profile_id):
    code = secrets.token_urlsafe(24)
    with connect() as db:
        db.execute("DELETE FROM telegram_handoffs WHERE expires_at <= now()")
        db.execute(
            "INSERT INTO telegram_handoffs (code_hash, profile_id) VALUES (%s, %s)",
            (code_hash(code), profile_id),
        )
    return code


def redeem_handoff(code, telegram_id):
    digest = code_hash(code)
    try:
        with connect() as db:
            handoff = db.execute(
                """SELECT profile_id FROM telegram_handoffs
                   WHERE code_hash = %s AND expires_at > now() FOR UPDATE""",
                (digest,),
            ).fetchone()
            if handoff is None:
                return None

            account = db.execute(
                "SELECT first_name, telegram_id FROM profiles WHERE id = %s FOR UPDATE",
                (handoff["profile_id"],),
            ).fetchone()
            if account is None or account["telegram_id"] not in (None, telegram_id):
                return None

            if account["telegram_id"] is None:
                db.execute(
                    "UPDATE profiles SET telegram_id = %s WHERE id = %s",
                    (telegram_id, handoff["profile_id"]),
                )
            db.execute("DELETE FROM telegram_handoffs WHERE code_hash = %s", (digest,))
            return account["first_name"]
    except psycopg.errors.UniqueViolation:
        return None
