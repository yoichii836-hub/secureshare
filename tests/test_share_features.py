import base64
import os
from datetime import datetime, timedelta

import bcrypt
import pytest

from app import create_app
from database.db import get_db, init_db
from encryption.encrypt import encrypt_file_data


@pytest.fixture()
def test_app(tmp_path):
    app = create_app()
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    app.config.update(
        TESTING=True,
        DATABASE=str(tmp_path / "test.db"),
        UPLOAD_FOLDER=str(upload_dir),
        SHARE_PASSWORD_MAX_ATTEMPTS=3,
        SHARE_PASSWORD_WINDOW_SECONDS=600,
    )

    with app.app_context():
        init_db()

    return app


@pytest.fixture()
def client(test_app):
    return test_app.test_client()


def _seed_shared_file(test_app, *, token, expires_at, max_downloads, download_count=0, is_active=1, share_password=None):
    plaintext = b"hello secure share"
    key = os.urandom(32)
    iv = os.urandom(16)
    encrypted = encrypt_file_data(plaintext, key, iv)
    stored_name = f"{token}.enc"

    with test_app.app_context():
        db = get_db()
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_verified) VALUES (?, ?, ?, 1)",
            ("tester", f"{token}@mail.test", "hash"),
        )
        user_id = db.execute("SELECT id FROM users WHERE username=?", ("tester",)).fetchone()["id"]

        file_path = os.path.join(test_app.config["UPLOAD_FOLDER"], stored_name)
        with open(file_path, "wb") as fh:
            fh.write(encrypted)

        db.execute(
            """
            INSERT INTO files (user_id, original_name, stored_name, file_size, file_type, encryption_key, iv)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                "sample.txt",
                stored_name,
                len(plaintext),
                "txt",
                base64.b64encode(key).decode(),
                base64.b64encode(iv).decode(),
            ),
        )
        file_id = db.execute("SELECT id FROM files WHERE stored_name=?", (stored_name,)).fetchone()["id"]

        db.execute(
            """
            INSERT INTO shared_files
            (file_id, shared_by, share_token, expires_at, download_count, max_downloads, is_public, is_active, password_hash)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                file_id,
                user_id,
                token,
                expires_at,
                download_count,
                max_downloads,
                is_active,
                bcrypt.hashpw(share_password.encode(), bcrypt.gensalt()).decode() if share_password else None,
            ),
        )
        db.commit()


def test_expired_share_returns_410(client, test_app):
    token = "expired-token"
    _seed_shared_file(
        test_app,
        token=token,
        expires_at=(datetime.now() - timedelta(hours=1)).isoformat(sep=" "),
        max_downloads=5,
        download_count=0,
    )

    response = client.get(f"/s/{token}")

    assert response.status_code == 410
    assert b"expired" in response.data.lower()


def test_download_limit_reached_returns_403(client, test_app):
    token = "limit-token"
    _seed_shared_file(
        test_app,
        token=token,
        expires_at=(datetime.now() + timedelta(hours=24)).isoformat(sep=" "),
        max_downloads=1,
        download_count=1,
    )

    response = client.get(f"/s/{token}")

    assert response.status_code == 403
    assert b"download limit" in response.data.lower()

    with test_app.app_context():
        db = get_db()
        log_row = db.execute(
            """
            SELECT action, status, details
            FROM share_access_log sal
            JOIN shared_files sf ON sf.id = sal.share_id
            WHERE sf.share_token=?
            ORDER BY sal.id DESC
            LIMIT 1
            """,
            (token,),
        ).fetchone()

    assert log_row["action"] == "access"
    assert log_row["status"] == "denied"
    assert log_row["details"] == "download_limit_reached"


def test_last_allowed_download_deactivates_share(client, test_app):
    token = "one-time-token"
    _seed_shared_file(
        test_app,
        token=token,
        expires_at=(datetime.now() + timedelta(hours=24)).isoformat(sep=" "),
        max_downloads=1,
        download_count=0,
    )

    response = client.get(f"/s/{token}")

    assert response.status_code == 200

    with test_app.app_context():
        db = get_db()
        row = db.execute(
            "SELECT download_count, is_active FROM shared_files WHERE share_token=?",
            (token,),
        ).fetchone()
        log_row = db.execute(
            """
            SELECT action, status
            FROM share_access_log sal
            JOIN shared_files sf ON sf.id = sal.share_id
            WHERE sf.share_token=?
            ORDER BY sal.id DESC
            LIMIT 1
            """,
            (token,),
        ).fetchone()

    assert row["download_count"] == 1
    assert row["is_active"] == 0
    assert log_row["action"] == "download"
    assert log_row["status"] == "success"


def test_share_password_rate_limit_returns_429(client, test_app):
    token = "protected-token"
    _seed_shared_file(
        test_app,
        token=token,
        expires_at=(datetime.now() + timedelta(hours=24)).isoformat(sep=" "),
        max_downloads=5,
        download_count=0,
        share_password="correct-password",
    )

    # First 3 bad attempts are allowed but rejected as invalid password
    for _ in range(3):
        r = client.post(f"/s/{token}", data={"password": "wrong"})
        assert r.status_code == 200
        assert b"incorrect password" in r.data.lower()

    # 4th attempt should be rate-limited
    blocked = client.post(f"/s/{token}", data={"password": "wrong"})
    assert blocked.status_code == 429
    assert b"too many password attempts" in blocked.data.lower()

    with test_app.app_context():
        db = get_db()
        limited_log = db.execute(
            """
            SELECT action, status, details
            FROM share_access_log sal
            JOIN shared_files sf ON sf.id = sal.share_id
            WHERE sf.share_token=?
            ORDER BY sal.id DESC
            LIMIT 1
            """,
            (token,),
        ).fetchone()

    assert limited_log["action"] == "password_check"
    assert limited_log["status"] == "denied"
    assert "rate_limited" in limited_log["details"]
