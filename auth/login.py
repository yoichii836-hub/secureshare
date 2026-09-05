from flask import Blueprint, render_template, request, redirect, url_for, session, flash, current_app
import bcrypt
from database.db import get_user_by_username, log_activity, verify_user

login_bp = Blueprint('login', __name__)

@login_bp.route('/', methods=['GET','POST'])
@login_bp.route('/login', methods=['GET','POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('encrypt.dashboard'))

    if request.method == 'POST':
        username = request.form.get('username','').strip()
        password = request.form.get('password','')

        if not username or not password:
            flash('Please fill in all fields.','danger')
            return render_template('login.html')

        user = get_user_by_username(username)
        if user and bcrypt.checkpw(password.encode(), user['password_hash'].encode()):
            if not user['is_verified']:
                if current_app.config.get('MAIL_CONFIGURED'):
                    flash('Please verify your email first.','warning')
                    return render_template('login.html')

                # In local/dev setups without working mail, auto-activate legacy accounts
                verify_user(user['id'])
                user = get_user_by_username(username)
                flash('Email verification is disabled here, so your account was activated automatically.','info')
            # Check 2FA
            if user['twofa_enabled']:
                session['pending_2fa_user_id'] = user['id']
                session['pending_2fa_username'] = user['username']
                return redirect(url_for('twofa.verify_2fa'))
            # Login success
            session.clear()
            session['user_id']  = user['id']
            session['username'] = user['username']
            session['email']    = user['email']
            session['avatar_color'] = user['avatar_color']
            log_activity(user['id'], 'login', f'Login from browser')
            flash(f'Welcome back, {username}! 👋','success')
            return redirect(url_for('encrypt.dashboard'))
        else:
            flash('Invalid username or password.','danger')

    return render_template('login.html')

@login_bp.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out safely.','info')
    return redirect(url_for('login.login'))
