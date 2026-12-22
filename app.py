import os
import re
import sqlite3
import logging

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, current_app, g
)
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

from database import get_db, init_db, close_db


load_dotenv()

csrf = CSRFProtect()

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[]
)


def create_app(test_config=None):
    app = Flask(__name__)

    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY", "development-secret-key"),
        FERNET_KEY=os.getenv("FERNET_KEY", ""),
        DATABASE=os.getenv("DATABASE", "accessguard.db"),
        ADMIN_USERNAME=os.getenv("ADMIN_USERNAME", "admin"),
        ADMIN_PASSWORD=os.getenv("ADMIN_PASSWORD", "Admin123!"),
        RBAC_ENABLED=os.getenv("RBAC_ENABLED", "true").lower() == "true",
        CSRF_ENABLED=os.getenv("CSRF_ENABLED", "true").lower() == "true",
        RATE_LIMIT_ENABLED=os.getenv("RATE_LIMIT_ENABLED", "true").lower() == "true",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False
    )

    if test_config:
        app.config.update(test_config)

    app.logger.setLevel(logging.INFO)

    if app.config["CSRF_ENABLED"]:
        csrf.init_app(app)

    limiter.init_app(app)

    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()
        seed_admin()

    @app.before_request
    def load_logged_in_user():
        user_id = session.get("user_id")
        g.user = None

        if user_id is not None:
            g.user = get_db().execute(
                "SELECT * FROM users WHERE id = ?",
                (user_id,)
            ).fetchone()

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    def login_required():
        if g.user is None:
            return redirect(url_for("login"))
        return None

    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        error = None

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
                error = "Username must contain 3–20 letters, numbers, or underscores."

            elif len(password) < 8 or len(password) > 64:
                error = "Password must be between 8 and 64 characters."

            elif not (
                re.search(r"[A-Z]", password)
                and re.search(r"[a-z]", password)
                and re.search(r"[0-9]", password)
                and re.search(r"[^A-Za-z0-9]", password)
            ):
                error = "Password needs an uppercase letter, a lowercase letter, a number, and a symbol."

            elif username.lower() in password.lower():
                error = "Password must not contain your username."

            else:
                db = get_db()

                existing_user = db.execute(
                    "SELECT id FROM users WHERE username = ?",
                    (username,)
                ).fetchone()

                if existing_user:
                    error = "Username is already registered."

                else:
                    try:
                        db.execute(
                            """
                            INSERT INTO users (username, password_hash, role)
                            VALUES (?, ?, 'user')
                            """,
                            (username, generate_password_hash(password))
                        )
                        db.commit()

                        return redirect(url_for("login"))

                    except sqlite3.IntegrityError:
                        db.rollback()
                        error = "Username is already registered."

                    except Exception:
                        db.rollback()
                        app.logger.exception("Unexpected registration error")
                        error = "Unable to create your account. Please try again."

        return render_template("register.html", error=error)

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit(
        "5 per minute",
        deduct_when=lambda response: g.get("login_failed", False),
        exempt_when=lambda: not current_app.config["RATE_LIMIT_ENABLED"]
    )
    def login():
        error = None

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            user = get_db().execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

            if user is None or not check_password_hash(
                user["password_hash"], password
            ):
                app.logger.warning("Failed login attempt")
                g.login_failed = True
                error = "Invalid username or password."

            else:
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("dashboard"))

        return render_template("login.html", error=error)

    @app.route("/dashboard", methods=["GET", "POST"])
    def dashboard():
        response = login_required()
        if response:
            return response

        error = None
        db = get_db()

        if request.method == "POST":
            note = request.form.get("private_note", "")

            if len(note) > 500:
                error = "Your note cannot exceed 500 characters."

            else:
                try:
                    cipher = Fernet(
                        current_app.config["FERNET_KEY"].encode()
                    )
                    encrypted_note = cipher.encrypt(note.encode()).decode()

                    db.execute(
                        """
                        INSERT INTO private_notes (user_id, encrypted_note)
                        VALUES (?, ?)
                        ON CONFLICT(user_id)
                        DO UPDATE SET encrypted_note = excluded.encrypted_note
                        """,
                        (g.user["id"], encrypted_note)
                    )
                    db.commit()

                except Exception:
                    db.rollback()
                    app.logger.exception("Private note could not be saved")
                    error = "Unable to save your note."

        note = ""

        saved_note = db.execute(
            """
            SELECT encrypted_note
            FROM private_notes
            WHERE user_id = ?
            """,
            (g.user["id"],)
        ).fetchone()

        if saved_note:
            try:
                cipher = Fernet(
                    current_app.config["FERNET_KEY"].encode()
                )
                note = cipher.decrypt(
                    saved_note["encrypted_note"].encode()
                ).decode()

            except (InvalidToken, ValueError):
                app.logger.exception("Private note could not be decrypted")
                error = "Unable to retrieve your private note."

        return render_template(
            "dashboard.html",
            username=g.user["username"],
            note=note,
            error=error
        )

    @app.route("/admin")
    def admin():
        response = login_required()
        if response:
            return response

        if current_app.config["RBAC_ENABLED"] and g.user["role"] != "admin":
            return render_template("error.html", message="Access denied."), 403

        users = get_db().execute(
            "SELECT id, username, role FROM users ORDER BY id"
        ).fetchall()

        return render_template("admin.html", users=users)

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.errorhandler(429)
    def too_many_requests(error):
        app.logger.warning("Login blocked for IP %s", request.remote_addr)
        return render_template(
            "error.html",
            message="Too many login attempts. Please try again in a minute."
        ), 429

    @app.errorhandler(403)
    def forbidden(error):
        return render_template(
            "error.html",
            message="You do not have permission to access this page."
        ), 403

    @app.errorhandler(404)
    def not_found(error):
        return render_template(
            "error.html",
            message="The requested page could not be found."
        ), 404

    @app.errorhandler(500)
    def internal_error(error):
        app.logger.error("An internal application error occurred")
        return render_template(
            "error.html",
            message="An unexpected error occurred."
        ), 500

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        return render_template(
            "error.html",
            message="The request could not be verified. Please try again."
        ), 400

    return app


def seed_admin():
    db = get_db()

    username = current_app.config["ADMIN_USERNAME"]
    password = current_app.config["ADMIN_PASSWORD"]

    existing_admin = db.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if existing_admin is None:
        db.execute(
            """
            INSERT INTO users (username, password_hash, role)
            VALUES (?, ?, 'admin')
            """,
            (username, generate_password_hash(password))
        )
        db.commit()


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)