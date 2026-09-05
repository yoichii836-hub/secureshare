import bcrypt
import pytest

from app import create_app
from database.db import get_db, init_db


@pytest.fixture()
def test_app(tmp_path):
    app = create_app()
    app.config.update(
        TESTING=True,
        DATABASE=str(tmp_path / "test_login.db"),
        UPLOAD_FOLDER=str(tmp_path / "uploads"),
    )

    with app.app_context():
        init_db()

    return app


@pytest.fixture()
def client(test_app):
    return test_app.test_client()


def _seed_unverified_user(test_app, username="sam_login"):
    pwd_hash = bcrypt.hashpw("P@ssword123".encode(), bcrypt.gensalt()).decode()

    with test_app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO users (username, email, password_hash, is_verified, verification_token)
            VALUES (?, ?, ?, 0, ?)
            """,
            (username, f"{username}@mail.test", pwd_hash, "token-123"),
        )
        user_id = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
        db.commit()

    return user_id


def test_unverified_user_can_login_when_mail_not_configured(client, test_app):
    _seed_unverified_user(test_app)
    test_app.config["MAIL_CONFIGURED"] = False

    response = client.post(
        "/login",
        data={"username": "sam_login", "password": "P@ssword123"},
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"dashboard" in response.data.lower()

    with test_app.app_context():
        db = get_db()
        row = db.execute("SELECT is_verified FROM users WHERE username=?", ("sam_login",)).fetchone()

    assert row["is_verified"] == 1


def test_unverified_user_stays_blocked_when_mail_is_configured(client, test_app):
    _seed_unverified_user(test_app, username="sam_mail")
    test_app.config["MAIL_CONFIGURED"] = True

    response = client.post(
        "/login",
        data={"username": "sam_mail", "password": "P@ssword123"},
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"please verify your email first" in response.data.lower()

    with client.session_transaction() as sess:
        assert "user_id" not in sess

    with test_app.app_context():
        db = get_db()
        row = db.execute("SELECT is_verified FROM users WHERE username=?", ("sam_mail",)).fetchone()

    assert row["is_verified"] == 0
