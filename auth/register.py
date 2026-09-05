from flask import Blueprint, render_template, request, redirect, url_for, session, flash, current_app
import bcrypt, secrets, random
from database.db import get_user_by_username, get_user_by_email, create_user, get_user_by_token, verify_user, add_notification

register_bp = Blueprint('register', __name__)

AVATAR_COLORS = ['#2ea44f','#388bfd','#a371f7','#e3b341','#f78166','#3fb950','#58a6ff','#d2a8ff']

def send_verification_email(email, username, token):
    try:
        from app import mail
        from flask_mail import Message
        verify_url = url_for('register.verify_email', token=token, _external=True)
        msg = Message(
            subject='✅ Verify your SecureShare account',
            recipients=[email],
            html=f'''
            <div style="font-family:'Segoe UI',sans-serif;max-width:520px;margin:auto;background:#0d1117;color:#e6edf3;padding:40px;border-radius:16px;border:1px solid #30363d;">
                <div style="text-align:center;margin-bottom:28px;">
                    <div style="font-size:2.5rem;">🔐</div>
                    <h1 style="color:#2ea44f;margin:8px 0;font-size:1.5rem;">SecureShare</h1>
                </div>
                <p style="margin-bottom:8px;">Hi <b>{username}</b>,</p>
                <p style="color:#8b949e;margin-bottom:24px;">Click the button below to verify your email and activate your account.</p>
                <div style="text-align:center;">
                    <a href="{verify_url}" style="display:inline-block;padding:14px 32px;background:#2ea44f;color:#fff;text-decoration:none;border-radius:10px;font-weight:700;font-size:1rem;">
                        ✅ Verify My Account
                    </a>
                </div>
                <p style="color:#6e7681;font-size:0.8rem;margin-top:24px;text-align:center;">This link expires in 24 hours.</p>
            </div>'''
        )
        mail.send(msg)
        return True
    except Exception as e:
        print(f"Email error: {e}")
        return False

@register_bp.route('/register', methods=['GET','POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('encrypt.dashboard'))

    if request.method == 'POST':
        username = request.form.get('username','').strip()
        email    = request.form.get('email','').strip().lower()
        password = request.form.get('password','')
        confirm  = request.form.get('confirm_password','')

        errors = []
        if len(username) < 3:  errors.append('Username must be at least 3 characters.')
        if '@' not in email:   errors.append('Enter a valid email address.')
        if len(password) < 8:  errors.append('Password must be at least 8 characters.')
        if password != confirm: errors.append('Passwords do not match.')

        if errors:
            for e in errors: flash(e,'danger')
            return render_template('register.html')

        if get_user_by_username(username):
            flash('Username already taken.','danger'); return render_template('register.html')
        if get_user_by_email(email):
            flash('Email already registered.','danger'); return render_template('register.html')

        pwd_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        token    = secrets.token_urlsafe(32)
        color    = random.choice(AVATAR_COLORS)
        create_user(username, email, pwd_hash, token, color)

        if current_app.config.get('MAIL_CONFIGURED'):
            sent = send_verification_email(email, username, token)
            msg = f'Account created! Check {email} to verify.' if sent else 'Account created! (Email failed — check .env)'
            flash(msg, 'success' if sent else 'warning')
        else:
            user = get_user_by_email(email)
            if user: verify_user(user['id'])
            add_notification(user['id'], '👋 Welcome!', f'Welcome to SecureShare, {username}! Start by uploading your first file.', 'success')
            flash('Account created! Please log in.','success')

        return redirect(url_for('login.login'))

    return render_template('register.html')

@register_bp.route('/verify/<token>')
def verify_email(token):
    user = get_user_by_token(token)
    if not user:
        flash('Invalid or expired link.','danger')
        return redirect(url_for('login.login'))
    verify_user(user['id'])
    add_notification(user['id'],'✅ Email Verified','Your email has been verified successfully!','success')
    flash('✅ Email verified! You can now log in.','success')
    return redirect(url_for('login.login'))
