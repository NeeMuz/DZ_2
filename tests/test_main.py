from fastapi.testclient import TestClient
from main import app
from database import fake_users_db
from security import get_password_hash
from models import UserInDB

client = TestClient(app)


def setup_user():
    fake_users_db.clear()
    password = "12345678"
    hashed = get_password_hash(password)
    user = UserInDB(
        username="testuser",
        email="test@example.com",
        hashed_password=hashed,
        role="user",
        is_active=True,
    )
    fake_users_db["testuser"] = user
    return password


def test_register():
    fake_users_db.clear()
    resp = client.post(
        "/register",
        json={
            "username": "newuser",
            "email": "new@example.com",
            "password": "12345678",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["username"] == "newuser"


def test_login_success():
    password = setup_user()
    resp = client.post(
        "/login",
        data={"username": "testuser", "password": password},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data


def test_login_wrong_password():
    setup_user()
    resp = client.post(
        "/login",
        data={"username": "testuser", "password": "wrong"},
    )
    assert resp.status_code == 401


def test_profile_requires_token():
    resp = client.get("/profile")
    assert resp.status_code in (401, 403)
