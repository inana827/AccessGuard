import os, sys
import pytest
from cryptography.fernet import Fernet

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DATABASE", ":memory:")
from app import create_app

PW, NEW = "Str0ng!pass", "N3w!secret99"


@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "t.db"),
                      "FERNET_KEY": Fernet.generate_key().decode(),
                      "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "Adm1n!pass",
                      "CSRF_ENABLED": False, "RATE_LIMIT_ENABLED": True})
    app.config["WTF_CSRF_ENABLED"] = False
    return app


def login(c, user="alice", pw=PW):
    return c.post("/login", data={"username": user, "password": pw})


@pytest.fixture
def client(app):
    c = app.test_client()
    c.post("/register", data={"username": "alice", "password": PW})
    return c


def test_change_password(client):
    login(client)
    client.post("/password", data={"current_password": PW, "new_password": NEW})
    client.post("/logout")
    assert login(client).status_code == 200
    assert login(client, pw=NEW).status_code == 302


def test_wrong_current_password_rejected(client):
    login(client)
    r = client.post("/password", data={"current_password": "x", "new_password": NEW})
    assert b"incorrect" in r.data


def test_delete_note(client):
    login(client)
    client.post("/dashboard", data={"private_note": "top secret"})
    assert b"top secret" in client.get("/dashboard").data
    client.post("/note/delete")
    assert b"top secret" not in client.get("/dashboard").data


def test_only_admin_deletes_users(client):
    login(client)
    assert client.post("/admin/users/1/delete").status_code == 403
    client.post("/logout")
    login(client, "admin", "Adm1n!pass")
    client.post("/admin/users/2/delete")
    client.post("/logout")
    assert login(client).status_code == 200


def test_rate_limit_counts_failures(client):
    for _ in range(5):
        assert login(client, pw="bad").status_code == 200
    assert login(client, pw="bad").status_code == 429
    assert client.get("/login").status_code == 429


def test_headers_health_and_duplicate_case(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert "Content-Security-Policy" in r.headers
    r = client.post("/register", data={"username": "ALICE", "password": NEW})
    assert b"already registered" in r.data