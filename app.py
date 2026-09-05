import os
from flask import Flask
from flask_mail import Mail
from config import Config
from database.db import init_db, close_db

mail = Mail()


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Local development only. Vercel production uses direct-to-storage uploads.
    if not app.config.get('IS_VERCEL'):
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

    mail.init_app(app)

    with app.app_context():
        init_db()

    app.teardown_appcontext(close_db)

    from auth.login import login_bp
    from auth.register import register_bp
    from auth.twofa import twofa_bp
    from encryption.encrypt import encrypt_bp
    from sharing.share import share_bp
    from notifications.notif import notif_bp

    app.register_blueprint(login_bp)
    app.register_blueprint(register_bp)
    app.register_blueprint(twofa_bp)
    app.register_blueprint(encrypt_bp)
    app.register_blueprint(share_bp)
    app.register_blueprint(notif_bp)

    return app


app = create_app()

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
