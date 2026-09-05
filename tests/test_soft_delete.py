import base64
import os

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
        DATABASE=str(tmp_path / "test_soft_delete.db"),
        UPLOAD_FOLDER=str(upload_dir),
    )

    with app.app_context():
        init_db()

    return app


@pytest.fixture()
def client(test_app):
    return test_app.test_client()


def _seed_user_and_file(test_app, stored_name="sample.enc"):
    with test_app.app_context():
        db = get_db()
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_verified) VALUES (?, ?, ?, 1)",
            ("softuser", "soft@test.local", "hash"),
        )
        user_id = db.execute("SELECT id FROM users WHERE username=?", ("softuser",)).fetchone()["id"]

        file_path = os.path.join(test_app.config["UPLOAD_FOLDER"], stored_name)
        with open(file_path, "wb") as fh:
            fh.write(b"encrypted-bytes")

        db.execute(
            """
            INSERT INTO files (user_id, original_name, stored_name, file_size, file_type, encryption_key, iv)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                "report.pdf",
                stored_name,
                100,
                "pdf",
                base64.b64encode(os.urandom(32)).decode(),
                base64.b64encode(os.urandom(16)).decode(),
            ),
        )
        file_id = db.execute("SELECT id FROM files WHERE stored_name=?", (stored_name,)).fetchone()["id"]
        db.commit()
    return user_id, file_id


def _login(client, user_id):
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess["username"] = "softuser"
        sess["email"] = "soft@test.local"
        sess["avatar_color"] = "#2ea44f"


def test_delete_moves_file_to_trash(client, test_app):
    user_id, file_id = _seed_user_and_file(test_app, "trash1.enc")
    _login(client, user_id)

    res = client.post(f"/delete/{file_id}", follow_redirects=True)

    assert res.status_code == 200
    assert b"moved to trash" in res.data.lower()

    with test_app.app_context():
        db = get_db()
        row = db.execute("SELECT is_deleted, deleted_at FROM files WHERE id=?", (file_id,)).fetchone()

    assert row["is_deleted"] == 1
    assert row["deleted_at"] is not None


def test_restore_file_from_trash(client, test_app):
    user_id, file_id = _seed_user_and_file(test_app, "trash2.enc")
    _login(client, user_id)

    client.post(f"/delete/{file_id}", follow_redirects=True)
    restore = client.post(f"/restore/{file_id}", follow_redirects=True)

    assert restore.status_code == 200
    assert b"restored" in restore.data.lower()

    with test_app.app_context():
        db = get_db()
        row = db.execute("SELECT is_deleted, deleted_at FROM files WHERE id=?", (file_id,)).fetchone()

    assert row["is_deleted"] == 0
    assert row["deleted_at"] is None


def test_delete_permanent_removes_db_and_file(client, test_app):
    user_id, file_id = _seed_user_and_file(test_app, "trash3.enc")
    _login(client, user_id)

    client.post(f"/delete/{file_id}", follow_redirects=True)
    file_path = os.path.join(test_app.config["UPLOAD_FOLDER"], "trash3.enc")
    assert os.path.exists(file_path)

    res = client.post(f"/delete-permanent/{file_id}", follow_redirects=True)

    assert res.status_code == 200
    assert b"permanently deleted" in res.data.lower()
    assert not os.path.exists(file_path)

    with test_app.app_context():
        db = get_db()
        row = db.execute("SELECT id FROM files WHERE id=?", (file_id,)).fetchone()

    assert row is None
