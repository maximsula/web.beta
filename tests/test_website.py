import re
import secrets
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from app import PASSWORD_HASHER, create_app
import password_reset
import storage


class DomainLoginTests(unittest.TestCase):
    def test_create_beta_id_links_open_the_registration_site(self):
        registration_url = "https://id.businessbeta.ru/register"
        home_url = "https://id.businessbeta.ru/"
        app = create_app({
            "TESTING": True,
            "SECRET_KEY": "registration-link-test",
            "BETA_START_LOOKUP_TOKEN": "registration-link-test",
            "TELEGRAM_BOT_USERNAME": "beta_test_bot",
            "BETA_ID_HOME_URL": home_url,
            "BETA_ID_REGISTER_URL": registration_url,
        })
        with app.test_client() as client:
            home = client.get("/").get_data(as_text=True)
            self.assertRegex(home, rf'href="{re.escape(home_url)}">\s*Войти в профиль')
            for path in ("/profile", "/login"):
                with self.subTest(path=path):
                    page = client.get(path).get_data(as_text=True)
                    self.assertRegex(page, rf'href="{re.escape(registration_url)}">\s*Создать \.Beta ID')
            self.assertEqual(client.get("/register").location, registration_url)

    def test_signed_in_header_hands_off_to_beta_id_home(self):
        app = create_app({
            "TESTING": True,
            "SECRET_KEY": "id-handoff-test",
            "BETA_START_LOOKUP_TOKEN": "id-handoff-test",
            "TELEGRAM_BOT_USERNAME": "beta_test_bot",
            "BETA_ID_HOME_URL": "https://id.businessbeta.ru",
            "BETA_ID_SHARED": True,
        })
        account = {"id": 7, "password_version": 2}
        with app.test_client() as client, patch.object(storage, "profile", return_value=account):
            with client.session_transaction() as session:
                session.update(profile_id=7, password_version=2)
            page = client.get("/").get_data(as_text=True)
            self.assertIn('action="/profile/beta-id"', page)
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', page)[1]
            with patch.object(storage, "issue_beta_id_handoff", return_value="example-code") as issue:
                self.assertEqual(client.post("/profile/beta-id").status_code, 400)
                response = client.post("/profile/beta-id", data={"csrf_token": csrf})
            issue.assert_called_once_with(7, 2)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["Referrer-Policy"], "origin")
            self.assertIn("https://id.businessbeta.ru", response.headers["Content-Security-Policy"])
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertIn(b'action="https://id.businessbeta.ru/api/auth/main-site"', response.data)
            self.assertIn(b'name="code" value="example-code"', response.data)

    def test_beta_id_login_on_domain_and_prefixed_ip(self):
        with patch.dict("os.environ", {"SITE_PREFIX": "/beta"}):
            app = create_app({
                "TESTING": True,
                "SECRET_KEY": "domain-login-test",
                "BETA_START_LOOKUP_TOKEN": "domain-login-test",
                "TELEGRAM_BOT_USERNAME": "beta_test_bot",
                "BETA_ID_SHARED": True,
                "SESSION_COOKIE_SECURE": True,
            })

        password = "A shared test password"
        email = "tester@example.test"
        account = {"id": 7, "password_hash": PASSWORD_HASHER.hash(password), "password_version": 0}
        for origin, prefix in [("https://businessbeta.ru", ""), ("https://2.27.106.3", "/beta")]:
            with self.subTest(origin=origin), app.test_client() as client:
                proxy = {"base_url": origin + prefix, "headers": {"X-Forwarded-Prefix": prefix}}
                form = client.get("/login", **proxy)
                self.assertIn(f"; Path={prefix or '/'};", form.headers["Set-Cookie"])
                csrf = re.search(rb'name="csrf_token" value="([^"]+)"', form.data)[1].decode()
                with patch.object(storage, "credentials", return_value=account) as lookup:
                    result = client.post(
                        "/login", data={"csrf_token": csrf, "email": email, "password": password}, **proxy
                    )
                lookup.assert_called_once_with(email)
                self.assertEqual(result.status_code, 303)
                self.assertEqual(result.location, prefix + "/profile")
                self.assertIn(f"; Path={prefix or '/'};", result.headers["Set-Cookie"])


class WebsiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app({
            "TESTING": True,
            "SESSION_COOKIE_SECURE": False,
            "PASSWORD_RESET_ORIGIN": "https://beta.example.test",
            "PASSWORD_RESET_FROM": "no-reply@beta.example.test",
        })
        with cls.app.app_context():
            storage.initialize()

    def setUp(self):
        self.client = self.app.test_client()
        self.email = f"{secrets.token_hex(8)}@example.test"
        self.password = "a local test password"
        self.telegram_id = secrets.randbelow(10**12) + 10**12
        self.bot_headers = {"Authorization": f"Bearer {self.app.config['BETA_START_LOOKUP_TOKEN']}"}

    def get_csrf(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        return re.search(rb'name="csrf_token" value="([^"]+)"', response.data)[1].decode()

    def register(self):
        response = self.client.post(
            "/register",
            data={
                "csrf_token": self.get_csrf("/register"),
                "fio": "Иванова Анна Сергеевна",
                "email": self.email,
                "password": self.password,
            },
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.location, "/profile")

    def issue_code(self):
        response = self.client.post(
            "/profile/telegram", data={"csrf_token": self.get_csrf("/profile")}
        )
        self.assertEqual(response.status_code, 303)
        target = urlsplit(response.location)
        self.assertEqual(target.hostname, "t.me")
        query = parse_qs(target.query)
        self.assertEqual(set(query), {"start"})
        return query["start"][0]

    def redeem(self, code, telegram_id, client=None):
        return (client or self.client).post(
            "/api/telegram/start",
            json={"code": code, "telegram_id": telegram_id},
            headers=self.bot_headers,
        )

    def test_homepage_serves_design_assets(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("От идеи до", page)
        self.assertIn(".Beta .Counsel", page)
        for path in ("site.css", "motion.js", "media/escalator.mp4", "media/beta-id-first.png", "media/beta-id-second.png"):
            with self.subTest(path=path):
                with self.client.get(f"/static/{path}") as asset:
                    self.assertEqual(asset.status_code, 200)

    def test_register_login_and_profile_update(self):
        self.register()
        with self.app.app_context():
            saved = storage.credentials(self.email)
        self.assertNotEqual(saved["password_hash"], self.password)
        self.assertEqual(
            self.client.post("/logout", data={"csrf_token": self.get_csrf("/profile")}).status_code,
            303,
        )
        self.assertEqual(self.client.post("/login", data={"email": self.email}).status_code, 400)
        self.assertEqual(
            self.client.post(
                "/login",
                data={"csrf_token": self.get_csrf("/login"), "email": self.email, "password": self.password},
            ).location,
            "/profile",
        )
        response = self.client.post(
            "/profile/settings",
            data={"csrf_token": self.get_csrf("/profile"), "fio": "Иванова Александра"},
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.redeem(self.issue_code(), self.telegram_id).json, {"first_name": "Александра"})

    def test_handoff_requires_secret_and_cannot_be_reused_or_moved_to_another_account(self):
        self.register()
        code = self.issue_code()
        self.assertEqual(
            self.client.post("/api/telegram/start", json={"code": code, "telegram_id": self.telegram_id}).status_code,
            401,
        )
        self.assertEqual(self.redeem(code, self.telegram_id).json, {"first_name": "Анна"})
        self.assertEqual(self.redeem(code, self.telegram_id).status_code, 404)

        code = self.issue_code()
        self.assertEqual(self.redeem(code, self.telegram_id + 1).status_code, 404)
        self.assertEqual(self.redeem(code, self.telegram_id).json, {"first_name": "Анна"})

    def test_concurrent_handoff_has_one_successful_response(self):
        self.register()
        code = self.issue_code()

        def claim():
            with self.app.test_client() as client:
                return self.redeem(code, self.telegram_id, client).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: claim(), range(2)))
        self.assertEqual(sorted(results), [200, 404])

    def test_password_reset_requires_the_email_link_and_revokes_the_previous_session(self):
        self.register()
        with self.app.test_client() as guest:
            login_page = guest.get("/login")
            self.assertNotIn("Сбросить пароль", login_page.get_data(as_text=True))
            csrf = re.search(rb'name="csrf_token" value="([^"]+)"', login_page.data)[1].decode()
            failed = guest.post("/login", data={"csrf_token": csrf, "email": self.email, "password": "incorrect"})
            self.assertIn("Сбросить пароль", failed.get_data(as_text=True))

            def deliver_immediately(task, email):
                task(password_reset.mailbox(email))
                return True

            with patch.object(password_reset, "submit", side_effect=deliver_immediately), patch.object(password_reset, "send_message") as mail:
                for email in (self.email, self.email, "missing@example.test"):
                    result = guest.post("/forgot-password", data={"csrf_token": csrf, "email": email})
                    self.assertIn("Если этот email привязан", result.get_data(as_text=True))
                mail.assert_called_once()
                token = re.search(r"https://beta\.example\.test/reset-password#([A-Za-z0-9_-]+)", mail.call_args.args[2])[1]

                replacement = "A different test password"
                data = {"csrf_token": csrf, "token": token, "password": replacement, "password_confirmation": replacement}
                changed = guest.post("/reset-password", data=data)
                self.assertEqual((changed.status_code, changed.location), (303, "/login"))
                self.assertEqual(mail.call_count, 2)

            self.assertNotIn("Настройки профиля", self.client.get("/profile").get_data(as_text=True))
            login_page = guest.get("/login")
            csrf = re.search(rb'name="csrf_token" value="([^"]+)"', login_page.data)[1].decode()
            self.assertEqual(guest.post("/reset-password", data={**data, "csrf_token": csrf}).status_code, 400)
            for candidate, status in ((self.password, 400), (replacement, 303)):
                self.assertEqual(guest.post("/login", data={
                    "csrf_token": csrf, "email": self.email, "password": candidate,
                }).status_code, status)
