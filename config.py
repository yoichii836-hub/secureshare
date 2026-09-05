import os
import secrets
from dotenv import load_dotenv

load_dotenv()


def _is_placeholder_mail_value(value):
    v = (value or '').strip().lower()
    if not v:
        return True
    placeholders = {
        'your-email@example.com', 'your_gmail@gmail.com', 'your-email@gmail.com',
        'your_email@gmail.com', 'your-email-app-password', 'your_gmail_app_password',
        'your-gmail-app-password', 'change-this-to-a-random-secret-key',
        'change-me-to-a-long-random-secret',
    }
    if v in placeholders:
        return True
    return ('example.com' in v or v.startswith('your-') or v.startswith('your_')
            or v.startswith('change-') or v.startswith('replace-'))


def _is_mail_configured(username, password):
    return not _is_placeholder_mail_value(username) and not _is_placeholder_mail_value(password)


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)

    IS_VERCEL = bool(os.environ.get('VERCEL'))
    BASE_DIR = '/tmp' if IS_VERCEL else os.path.dirname(os.path.abspath(__file__))

    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024
    ALLOWED_EXTENSIONS = {'txt','pdf','png','jpg','jpeg','gif','docx','xlsx','zip','mp4','mp3','pptx','csv'}

    # Persistent PostgreSQL in production. Local development keeps SQLite.
    DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
    DATABASE = os.path.join(BASE_DIR, 'secureshare.db') if IS_VERCEL else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database', 'secureshare.db')

    STORAGE_LIMIT = 100 * 1024 * 1024
    STORAGE_WARN_LEVEL_1 = int(os.environ.get('STORAGE_WARN_LEVEL_1', '70'))
    STORAGE_WARN_LEVEL_2 = int(os.environ.get('STORAGE_WARN_LEVEL_2', '90'))

    # Persistent private object storage. Required for Vercel production uploads.
    SUPABASE_URL = os.environ.get('SUPABASE_URL', '').strip().rstrip('/')
    SUPABASE_SERVICE_ROLE_KEY = os.environ.get('SUPABASE_SERVICE_ROLE_KEY', '').strip()
    SUPABASE_BUCKET = os.environ.get('SUPABASE_BUCKET', 'secureshare').strip()

    MAIL_SERVER = 'smtp.gmail.com'
    MAIL_PORT = 587
    MAIL_USE_TLS = True
    MAIL_USERNAME = os.environ.get('MAIL_USERNAME', '')
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD', '')
    MAIL_DEFAULT_SENDER = MAIL_USERNAME
    MAIL_CONFIGURED = _is_mail_configured(MAIL_USERNAME, MAIL_PASSWORD)

    SHARE_EXPIRY_OPTIONS = [1, 6, 24, 72, 168, 720]
    SHARE_PASSWORD_MAX_ATTEMPTS = int(os.environ.get('SHARE_PASSWORD_MAX_ATTEMPTS', '5'))
    SHARE_PASSWORD_WINDOW_SECONDS = int(os.environ.get('SHARE_PASSWORD_WINDOW_SECONDS', '600'))

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = IS_VERCEL
