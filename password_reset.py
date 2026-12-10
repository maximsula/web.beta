import smtplib
from concurrent.futures import ThreadPoolExecutor
from email.errors import HeaderParseError
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from threading import BoundedSemaphore
from urllib.parse import urlsplit

import psycopg
from flask import current_app

import storage

WORKERS = ThreadPoolExecutor(max_workers=2, thread_name_prefix="password-mail")
QUEUE_SLOTS = BoundedSemaphore(20)


def mailbox(value):
    address = Address(addr_spec=value)
    if not address.domain or address.addr_spec != value:
        raise ValueError("An exact email address is required")
    return address


def configured(config):
    origin = config["PASSWORD_RESET_ORIGIN"]
    sender = config["PASSWORD_RESET_FROM"]
    if not origin and not sender:
        return False
    target = urlsplit(origin)
    if (target.scheme != "https" or not target.hostname or target.username is not None
            or target.path or target.query or target.fragment or not sender):
        raise ValueError("Set an HTTPS PASSWORD_RESET_ORIGIN and a valid PASSWORD_RESET_FROM")
    mailbox(sender)
    return True


def submit(task, email):
    if not QUEUE_SLOTS.acquire(blocking=False):
        return False
    app = current_app._get_current_object()

    def deliver():
        with app.app_context():
            try:
                task(mailbox(email))
            except (OSError, smtplib.SMTPException, psycopg.Error, ValueError, HeaderParseError) as error:
                app.logger.warning("Password email failed (%s)", type(error).__name__)

    try:
        future = WORKERS.submit(deliver)
    except RuntimeError:
        QUEUE_SLOTS.release()
        return False
    future.add_done_callback(lambda _: QUEUE_SLOTS.release())
    return True


def send_message(recipient, subject, body):
    sender = mailbox(current_app.config["PASSWORD_RESET_FROM"])
    message = EmailMessage()
    message["From"] = Address(display_name=".Beta", username=sender.username, domain=sender.domain)
    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(usegmt=True)
    message["Message-ID"] = make_msgid(domain=sender.domain)
    message.set_content(body)
    with smtplib.SMTP("127.0.0.1", current_app.config["PASSWORD_RESET_SMTP_PORT"], timeout=5) as smtp:
        smtp.send_message(message, from_addr=sender.addr_spec, to_addrs=[recipient.addr_spec])


def send_reset(recipient):
    token = storage.issue_password_reset(recipient.addr_spec)
    if token:
        link = f"{current_app.config['PASSWORD_RESET_ORIGIN']}/reset-password#{token}"
        send_message(
            recipient, "Сброс пароля .Beta",
            f"Чтобы задать новый пароль для .Beta и Beta ID, откройте ссылку:\n{link}\n\n"
            "Ссылка действует 30 минут. Если вы не запрашивали сброс, письмо можно проигнорировать.",
        )


def send_confirmation(recipient):
    send_message(
        recipient, "Пароль .Beta изменён",
        "Пароль от .Beta и Beta ID был изменён. Если это сделали не вы, запросите сброс пароля на сайте.",
    )
