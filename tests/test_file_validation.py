from flask import Flask

from utils.file_handler import validate_upload_content


def _app_with_config(max_size=1024 * 1024):
    app = Flask(__name__)
    app.config['ALLOWED_EXTENSIONS'] = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'docx', 'xlsx', 'zip', 'mp4', 'mp3', 'pptx', 'csv'}
    app.config['MAX_CONTENT_LENGTH'] = max_size
    return app


def test_valid_png_signature_passes():
    app = _app_with_config()
    png_header = b'\x89PNG\r\n\x1a\n' + b'\x00' * 32

    with app.app_context():
        ok, err = validate_upload_content('image.png', png_header)

    assert ok is True
    assert err is None


def test_extension_content_mismatch_rejected():
    app = _app_with_config()
    fake_png = b'just plain text pretending to be png'

    with app.app_context():
        ok, err = validate_upload_content('image.png', fake_png)

    assert ok is False
    assert 'does not match' in err.lower()


def test_text_file_with_binary_content_rejected():
    app = _app_with_config()
    binary_blob = b'\x00\x01\x02\xff\xfe'

    with app.app_context():
        ok, err = validate_upload_content('notes.txt', binary_blob)

    assert ok is False
    assert 'does not match' in err.lower()


def test_file_size_limit_rejected():
    app = _app_with_config(max_size=10)
    data = b'01234567890'  # 11 bytes

    with app.app_context():
        ok, err = validate_upload_content('small.txt', data)

    assert ok is False
    assert 'too large' in err.lower()
