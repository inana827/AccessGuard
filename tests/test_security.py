import re
import pytest

from app import create_app
from database import get_db


@pytest.fixture
def app_instance(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key",
       "FERNET_KEY": "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
        "DATABASE": str(tmp_path / "test.db"),
        "ADMIN_USERNAME": "admin",
        "ADMIN_PASSWORD": "Admin123!",
        "RBAC_ENABLED": True,
        "CSRF_ENABLED": True,
        "RATE_LIMIT_ENABLED": False,
        "SESSION_COOKIE_SECURE": False
    })

    yield app


@pytest.fixture
def client(app_instance):
    return app_instance.test_client()


def get_csrf_token(client, page):
    response = client.get(page)
    html = response.get_data(as_text=True)

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        html
    )

    assert match is not None, f"CSRF token not found on {page}"
    return match.group(1)


def register_user(client, username, password):
    token = get_csrf_token(client, "/register")

    return client.post(
        "/register",
        data={
            "username": username,
            "password": password,
            "csrf_token": token
        },
        follow_redirects=True
    )


def login_user(client, username, password):
    token = get_csrf_token(client, "/login")

    return client.post(
        "/login",
        data={
            "username": username,
            "password": password,
            "csrf_token": token
        },
        follow_redirects=True
    )


def test_registration_and_password_hash(client, app_instance):
    register_user(client, "alice", "Password123!")

    with app_instance.app_context():
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?",
            ("alice",)
        ).fetchone()

        assert user is not None
        assert user["password_hash"] != "Password123!"


def test_invalid_username_rejected(client):
    token = get_csrf_token(client, "/register")

    response = client.post(
        "/register",
        data={
            "username": "bad name!",
            "password": "Password123!",
            "csrf_token": token
        }
    )

    assert b"Username must contain" in response.data


def test_short_password_rejected(client):
    token = get_csrf_token(client, "/register")

    response = client.post(
        "/register",
        data={
            "username": "alice",
            "password": "123",
            "csrf_token": token
        }
    )

    assert b"Password must be between" in response.data


def test_rbac_blocks_normal_user(client):
    register_user(client, "alice", "Password123!")
    login_user(client, "alice", "Password123!")

    response = client.get("/admin")

    assert response.status_code == 403


def test_rbac_allows_admin(client, app_instance):
    with app_instance.app_context():
        admin = get_db().execute(
            "SELECT username, role, password_hash FROM users WHERE username = ?",
            ("admin",)
        ).fetchone()

        print("ADMIN ACCOUNT:", dict(admin) if admin else None)

    response = login_user(client, "admin", "Admin123!")

    print("LOGIN RESPONSE:", response.status_code)
    print("LOGIN PAGE:", response.request.path)
    print("RESPONSE CONTENT:", response.get_data(as_text=True)[:500])

    response = client.get("/admin")

    assert response.status_code == 200


def test_csrf_rejects_missing_token(client):
    response = client.post(
        "/login",
        data={
            "username": "admin",
            "password": "Admin123!"
        }
    )

    assert response.status_code == 400


def test_rate_limiter_blocks_sixth_attempt(client, app_instance):
    app_instance.config["RATE_LIMIT_ENABLED"] = True

    statuses = []

    token = get_csrf_token(client, "/login")

    for _ in range(6):

        response = client.post(
            "/login",
            data={
                "username": "wrong",
                "password": "WrongPassword123",
                "csrf_token": token
            }
        )

        statuses.append(response.status_code)

    assert 429 in statuses
    assert client.get("/login").status_code == 429


def test_private_note_is_encrypted_and_isolated(
    client, app_instance
):
    register_user(client, "alice", "Password123!")
    login_user(client, "alice", "Password123!")

    token = get_csrf_token(client, "/dashboard")

    client.post(
        "/dashboard",
        data={
            "private_note": "Alice private information",
            "csrf_token": token
        }
    )

    with app_instance.app_context():
        saved_note = get_db().execute(
            "SELECT encrypted_note FROM private_notes"
        ).fetchone()

        assert saved_note is not None
        assert saved_note["encrypted_note"] != "Alice private information"

    token = get_csrf_token(client, "/dashboard")
    client.post(
        "/logout",
        data={"csrf_token": token}
    )

    register_user(client, "bob", "Password123!")
    login_user(client, "bob", "Password123!")

    response = client.get("/dashboard")

    assert b"Alice private information" not in response.data


def test_weak_password_rejected(client):
    response = register_user(client, "carol", "password")

    assert b"Password needs" in response.data