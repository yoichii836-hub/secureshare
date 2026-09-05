import io

import pytest

from app import create_app
from database.db import get_db, init_db


@pytest.fixture()
def test_app(tmp_path):
    app = create_app()
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    app.config.update(
        TESTING=True,
        DATABASE=str(tmp_path / "test_quota.db"),
        UPLOAD_FOLDER=str(upload_dir),
        STORAGE_LIMIT=100,
        STORAGE_WARN_LEVEL_1=70,
        STORAGE_WARN_LEVEL_2=90,
    )

    with app.app_context():
        init_db()

    return app


@pytest.fixture()
def client(test_app):
    return test_app.test_client()


def _seed_user(test_app):
    with test_app.app_context():
        db = get_db()
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_verified) VALUES (?, ?, ?, 1)",
            ("quotauser", "quota@test.local", "hash"),
        )
        user_id = db.execute("SELECT id FROM users WHERE username=?", ("quotauser",)).fetchone()["id"]
        db.commit()
    return user_id


def _login(client, user_id):
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["username"] = "quotauser"
        sess["email"] = "quota@test.local"
        sess["avatar_color"] = "#2ea44f"


def _upload_text(client, size, filename):
    return client.post(
        "/upload",
        data={"file": (io.BytesIO(b"a" * size), filename)},
        content_type="multipart/form-data",
        follow_redirects=True,
    )


def test_quota_warning_and_critical_only_once(client, test_app):
    user_id = _seed_user(test_app)
    _login(client, user_id)

    # 60% -> no quota alert
    r1 = _upload_text(client, 60, "a1.txt")
    assert r1.status_code == 200

    # 75% -> warning alert
    r2 = _upload_text(client, 15, "a2.txt")
    assert r2.status_code == 200

    # 95% -> critical alert
    r3 = _upload_text(client, 20, "a3.txt")
    assert r3.status_code == 200

    # still above 90% -> should not duplicate critical alert
    r4 = _upload_text(client, 1, "a4.txt")
    assert r4.status_code == 200

    with test_app.app_context():
        db = get_db()
        warn_count = db.execute(
            "SELECT COUNT(*) as c FROM notifications WHERE user_id=? AND title='⚠️ Storage Warning'",
            (user_id,),
        ).fetchone()["c"]
        critical_count = db.execute(
            "SELECT COUNT(*) as c FROM notifications WHERE user_id=? AND title='🚨 Storage Critical'",
            (user_id,),
        ).fetchone()["c"]

    assert warn_count == 1
    assert critical_count == 1


def test_upload_blocked_when_storage_limit_exceeded(client, test_app):
    user_id = _seed_user(test_app)
    _login(client, user_id)

    ok = _upload_text(client, 95, "limit1.txt")
    assert ok.status_code == 200

    blocked = _upload_text(client, 10, "limit2.txt")
    assert blocked.status_code == 200
    assert b"storage limit exceeded" in blocked.data.lower()

    with test_app.app_context():
        db = get_db()
        file_count = db.execute("SELECT COUNT(*) as c FROM files WHERE user_id=?", (user_id,)).fetchone()["c"]

    assert file_count == 1
