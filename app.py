import functools
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import (
    Blueprint,
    Flask,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.sessions import SecureCookieSessionInterface
from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import password_reset
import storage

site = Blueprint("site", __name__)
FIO_PART = re.compile(r"[^\W\d_]+(?:[-'’][^\W\d_]+)*")
EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
START_CODE = re.compile(r"[A-Za-z0-9_-]{32}")
RESET_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
PASSWORD_HASHER = PasswordHash.recommended()


class SiteSessionInterface(SecureCookieSessionInterface):
    def get_cookie_path(self, app):
        return app.config["SESSION_COOKIE_PATH"] or request.script_root or super().get_cookie_path(app)


def create_app(config=None):
    load_dotenv(Path(__file__).with_name(".env"))
    app = Flask(__name__)
    app.session_interface = SiteSessionInterface()
    app.config.from_mapping(
        SECRET_KEY=os.getenv("APP_SECRET_KEY"),
        DATABASE={
            "host": os.getenv("DB_HOST", "127.0.0.1"),
            "port": os.getenv("DB_PORT", "5432"),
            "dbname": os.getenv("DB_NAME", "beta_web"),
            "user": os.getenv("DB_USER", "beta_web"),
            "password": os.getenv("DB_PASSWORD", ""),
        },
        TELEGRAM_BOT_USERNAME=os.getenv("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@"),
        BETA_START_LOOKUP_TOKEN=os.getenv("BETA_START_LOOKUP_TOKEN", "").strip(),
        BETA_ID_HOME_URL=os.getenv("BETA_ID_HOME_URL", "").strip(),
        BETA_ID_PROFILE_URL=os.getenv("BETA_ID_PROFILE_URL", "").strip(),
        BETA_ID_REGISTER_URL=os.getenv("BETA_ID_REGISTER_URL", "").strip(),
        PASSWORD_RESET_FROM=os.getenv("PASSWORD_RESET_FROM", "").strip(),
        PASSWORD_RESET_ORIGIN=os.getenv("PASSWORD_RESET_ORIGIN", "").strip().rstrip("/"),
        PASSWORD_RESET_SMTP_PORT=int(os.getenv("PASSWORD_RESET_SMTP_PORT", "25")),
        SESSION_COOKIE_NAME="beta_web_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "false").lower() == "true",
        TRUST_PROXY_PREFIX=os.getenv("SITE_PREFIX", "") != "",
        BETA_ID_SHARED=os.getenv("BETA_ID_SHARED", "false").lower() == "true",
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if config:
        app.config.update(config)
    if app.config["BETA_ID_HOME_URL"]:
        id_home = urlsplit(app.config["BETA_ID_HOME_URL"])
        if (id_home.scheme != "https" or not id_home.hostname or id_home.username is not None
                or id_home.path not in ("", "/") or id_home.query or id_home.fragment):
            raise RuntimeError("Set BETA_ID_HOME_URL to the HTTPS root of Beta ID")
        app.config["BETA_ID_HOME_URL"] = f"{id_home.scheme}://{id_home.netloc}/"
    app.config["PASSWORD_RESET_ENABLED"] = password_reset.configured(app.config)
    for key in ("SECRET_KEY", "BETA_START_LOOKUP_TOKEN"):
        if not app.config[key]:
            raise RuntimeError(f"Set {'APP_SECRET_KEY' if key == 'SECRET_KEY' else key} in .env")
    if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", app.config["TELEGRAM_BOT_USERNAME"]):
        raise RuntimeError("Set a valid TELEGRAM_BOT_USERNAME in .env")

    if app.config["TRUST_PROXY_PREFIX"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_prefix=1)
    app.register_blueprint(site)
    return app


def telegram_url(code=None):
    username = current_app.config["TELEGRAM_BOT_USERNAME"]
    return f"https://t.me/{username}" + (f"?start={code}" if code else "")


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@site.context_processor
def shared_template_fields():
    return {
        "account": g.account,
        "csrf_token": csrf_token,
        "bot_url": telegram_url(),
        "beta_id_home_url": current_app.config["BETA_ID_HOME_URL"],
        "beta_id_handoff_enabled": bool(
            current_app.config["BETA_ID_HOME_URL"] and current_app.config["BETA_ID_SHARED"]
        ),
        "beta_id_profile_url": current_app.config["BETA_ID_PROFILE_URL"],
        "beta_id_register_url": current_app.config["BETA_ID_REGISTER_URL"],
    }


@site.before_request
def load_account_and_check_form():
    g.account = None
    if request.endpoint == "site.redeem_start":
        return
    if request.method == "POST":
        expected = session.get("csrf_token")
        submitted = request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(expected.encode(), submitted.encode()):
            if request.endpoint in {"site.login", "site.register"}:
                return render_template(
                    "auth.html",
                    register=request.endpoint == "site.register",
                    error="Форма устарела. Введите пароль ещё раз.",
                ), 400
            abort(400)
    if "profile_id" in session:
        g.account = storage.profile(session["profile_id"])
        if g.account is None or session.get("password_version", 0) != g.account["password_version"]:
            session.clear()
            g.account = None


@site.after_request
def response_headers(response):
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    form_sources = "'self' https://t.me"
    if request.endpoint == "site.open_beta_id" and response.status_code == 200:
        form_sources += " " + current_app.config["BETA_ID_HOME_URL"].rstrip("/")
        response.headers["Referrer-Policy"] = "origin"
    response.headers["Content-Security-Policy"] = (
        f"default-src 'self'; frame-ancestors 'none'; form-action {form_sources}; base-uri 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def require_account(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.account is None:
            return redirect(url_for("site.login"), code=303)
        return view(*args, **kwargs)

    return wrapped


def read_fio(value):
    parts = value.split()
    if (2 <= len(parts) <= 8 and len(" ".join(parts)) <= 180
            and all(len(part) <= 100 and FIO_PART.fullmatch(part) for part in parts)):
        return " ".join(parts), parts[1]
    return None


def password_matches(password_hash, password):
    if not password_hash:
        return False
    if current_app.config["BETA_ID_SHARED"]:
        try:
            return PASSWORD_HASHER.verify(password, password_hash)
        except UnknownHashError:
            return False
    return check_password_hash(password_hash, password)


def hash_password(password):
    if current_app.config["BETA_ID_SHARED"]:
        return PASSWORD_HASHER.hash(password)
    return generate_password_hash(password)


def open_session(profile_id, password_version=0):
    session.clear()
    session["profile_id"] = profile_id
    session["password_version"] = password_version
    return redirect(url_for("site.profile"), code=303)


@site.get("/")
def home():
    return render_template("home.html")


@site.post("/profile/beta-id")
def open_beta_id():
    home_url = current_app.config["BETA_ID_HOME_URL"]
    if not home_url or not current_app.config["BETA_ID_SHARED"] or g.account is None:
        return redirect(home_url or url_for("site.profile"), code=303)

    code = storage.issue_beta_id_handoff(g.account["id"], g.account["password_version"])
    return render_template("beta_id_handoff.html", action=home_url + "api/auth/main-site", code=code)


@site.get("/profile")
def profile():
    return render_template("profile.html")


@site.route("/register", methods=["GET", "POST"])
def register():
    registration_url = current_app.config["BETA_ID_REGISTER_URL"]
    if request.method == "GET" and registration_url:
        return redirect(registration_url)
    error = None
    if request.method == "POST":
        fio = read_fio(request.form.get("fio", ""))
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not fio:
            error = "Введите фамилию и имя. Отчество можно добавить, если оно есть."
        elif len(email) > 254 or not EMAIL.fullmatch(email):
            error = "Проверьте адрес электронной почты."
        elif not 8 <= len(password) <= 128:
            error = "Введите пароль длиной от 8 до 128 символов."
        else:
            account = storage.add_profile(*fio, email, hash_password(password))
            if account:
                return open_session(account["id"])
            error = "Этот адрес уже зарегистрирован. Войдите в свой профиль."
    return render_template("auth.html", register=True, error=error), 400 if error else 200


@site.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        account = storage.credentials(email) if len(email) <= 254 and password else None
        if account and password_matches(account["password_hash"], password):
            return open_session(account["id"], account["password_version"])
        error = "Проверьте адрес электронной почты и пароль."
    return render_template(
        "auth.html", register=False, error=error,
        show_password_reset=bool(error) and current_app.config["PASSWORD_RESET_ENABLED"],
    ), 400 if error else 200


@site.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if not current_app.config["PASSWORD_RESET_ENABLED"]:
        abort(404)
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if EMAIL.fullmatch(email) and len(email) <= 254:
            if not password_reset.submit(password_reset.send_reset, email):
                return render_template(
                    "password_reset.html", step="request", error="Сервис занят. Попробуйте через минуту."
                ), 503
        return render_template("password_reset.html", step="sent")
    return render_template("password_reset.html", step="request")


@site.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    if not current_app.config["PASSWORD_RESET_ENABLED"]:
        abort(404)
    if request.method == "GET":
        return render_template("password_reset.html", step="reset")

    token = request.form.get("token", "")
    password = request.form.get("password", "")
    if not RESET_TOKEN.fullmatch(token) or not storage.password_reset_active(token):
        return render_template("password_reset.html", step="invalid"), 400
    if not 8 <= len(password) <= 128:
        error = "Введите пароль длиной от 8 до 128 символов."
    elif password != request.form.get("password_confirmation", ""):
        error = "Пароли не совпадают."
    else:
        account = storage.replace_password(token, hash_password(password))
        if account is None:
            return render_template("password_reset.html", step="invalid"), 400
        session.clear()
        password_reset.submit(password_reset.send_confirmation, account["email"])
        flash("Пароль обновлён. Войдите с новым паролем.")
        return redirect(url_for("site.login"), code=303)
    return render_template("password_reset.html", step="reset", token=token, error=error), 400


@site.post("/profile/settings")
@require_account
def settings():
    fio = read_fio(request.form.get("fio", ""))
    if not fio:
        return render_template("profile.html", settings_error="Введите фамилию и имя."), 400
    storage.update_fio(g.account["id"], *fio)
    return redirect(url_for("site.profile", saved=1), code=303)


@site.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("site.profile"), code=303)


@site.post("/profile/telegram")
@require_account
def open_telegram():
    if not g.account["first_name"]:
        return render_template("profile.html", settings_error="Введите фамилию и имя перед переходом в Telegram."), 400
    return redirect(telegram_url(storage.issue_handoff(g.account["id"])), code=303)


@site.post("/api/telegram/start")
def redeem_start():
    expected = f"Bearer {current_app.config['BETA_START_LOOKUP_TOKEN']}"
    if not secrets.compare_digest(request.headers.get("Authorization", "").encode(), expected.encode()):
        return {"error": "unauthorized"}, 401
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return {"error": "invalid_request"}, 400
    code = payload.get("code")
    telegram_id = payload.get("telegram_id")
    if not (isinstance(code, str) and START_CODE.fullmatch(code)):
        return {"error": "invalid_request"}, 400
    if type(telegram_id) is not int or not 0 < telegram_id < 2**63:
        return {"error": "invalid_request"}, 400

    first_name = storage.redeem_handoff(code, telegram_id)
    if first_name is None:
        return {"error": "code_unavailable"}, 404
    return {"first_name": first_name}


if __name__ == "__main__":
    from waitress import serve

    app = create_app()
    with app.app_context():
        storage.initialize()
    proxy_options = {"trusted_proxy": "127.0.0.1"} if app.config["TRUST_PROXY_PREFIX"] else {}
    serve(app, host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8000")), **proxy_options)
