import secrets, base64, io, bcrypt, math
from datetime import datetime, timedelta
from flask import (Blueprint, request, redirect, url_for, session, flash,
                   render_template, send_file, current_app)
from database.db import (get_file_by_id, save_share_token, get_shared_file_by_token,
                          increment_share_downloads, get_file_shares, delete_share,
                          log_activity, add_notification, deactivate_share,
                          deactivate_expired_shares, log_share_access,
                          record_share_password_attempt, count_share_password_attempts,
                          get_oldest_attempt_in_window, clear_share_password_attempts)
from encryption.decrypt import decrypt_file
from utils.storage import create_signed_download_url, download_bytes, is_external_storage_configured

share_bp = Blueprint('share', __name__)


def _coerce_datetime(value):
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return datetime.strptime(value, '%Y-%m-%d %H:%M:%S')
    return None


def _expiry_label(hours):
    mapping = {
        1: '1 Hour',
        6: '6 Hours',
        24: '1 Day',
        72: '3 Days',
        168: '7 Days',
        720: '30 Days',
    }
    return mapping.get(hours, f'{hours} hours')


def _get_request_meta():
    forwarded = request.headers.get('X-Forwarded-For', '')
    ip_address = forwarded.split(',')[0].strip() if forwarded else (request.remote_addr or 'unknown')
    user_agent = (request.user_agent.string or 'unknown')[:255]
    return ip_address, user_agent

@share_bp.route('/share/<int:file_id>', methods=['GET','POST'])
def create_share(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login.login'))
    rec = get_file_by_id(file_id, session['user_id'])
    if not rec:
        flash('File not found.','danger')
        return redirect(url_for('encrypt.dashboard'))

    new_url = None
    if request.method == 'POST':
        expiry_options = current_app.config['SHARE_EXPIRY_OPTIONS']
        try:
            expiry_hrs = int(request.form.get('expiry_hours', 24))
        except (TypeError, ValueError):
            expiry_hrs = 24
        if expiry_hrs not in expiry_options:
            expiry_hrs = 24

        max_dl_raw = (request.form.get('max_downloads', '10') or '10').strip().lower()
        if max_dl_raw in {'0', 'unlimited', 'infinite'}:
            max_dl = None
        else:
            try:
                max_dl = int(max_dl_raw)
            except (TypeError, ValueError):
                max_dl = 10
            if max_dl <= 0:
                max_dl = None

        share_email  = request.form.get('share_email','').strip() or None
        share_pwd    = request.form.get('share_password','').strip()
        is_public    = 0 if share_email else 1

        token     = secrets.token_urlsafe(32)
        expires   = datetime.now() + timedelta(hours=expiry_hrs)
        pwd_hash  = bcrypt.hashpw(share_pwd.encode(), bcrypt.gensalt()).decode() if share_pwd else None

        save_share_token(file_id, session['user_id'], token, expires, max_dl, share_email, pwd_hash, is_public)
        new_url = url_for('share.download_shared', token=token, _external=True)

        log_activity(session['user_id'], 'share_created', f'Shared: {rec["original_name"]}')
        add_notification(session['user_id'], '🔗 Share Link Created',
                         f'Share link for "{rec["original_name"]}" created.', 'info')
        flash('✅ Share link created!','success')

    deactivate_expired_shares()
    shares = []
    now = datetime.now()
    for s in get_file_shares(file_id, session['user_id']):
        item = dict(s)
        expires_at = _coerce_datetime(item.get('expires_at'))
        is_expired = expires_at is not None and now > expires_at

        max_dl = item.get('max_downloads')
        limit_enabled = max_dl is not None and int(max_dl) > 0
        is_limit_reached = limit_enabled and int(item.get('download_count', 0)) >= int(max_dl)

        item['is_expired'] = is_expired
        item['is_limit_reached'] = is_limit_reached
        item['is_active_now'] = bool(item.get('is_active', 1)) and not is_expired and not is_limit_reached
        shares.append(item)

    return render_template('share.html', file=rec, shares=shares, new_share_url=new_url,
                           expiry_options=current_app.config['SHARE_EXPIRY_OPTIONS'],
                           expiry_label=_expiry_label,
                           now=now)

@share_bp.route('/s/<token>', methods=['GET','POST'])
def download_shared(token):
    deactivate_expired_shares()
    share = get_shared_file_by_token(token)
    if not share:
        return render_template('share_error.html', error='This link is invalid.'), 404

    ip_address, user_agent = _get_request_meta()

    if not bool(share['is_active']):
        log_share_access(share['id'], share['file_id'], 'access', 'denied', 'inactive_link', ip_address, user_agent)
        return render_template('share_error.html', error='This share link is no longer active.'), 410

    expires_at = _coerce_datetime(share['expires_at'])
    if expires_at and datetime.now() > expires_at:
        deactivate_share(share['id'])
        log_share_access(share['id'], share['file_id'], 'access', 'denied', 'expired_link', ip_address, user_agent)
        return render_template('share_error.html', error='This share link has expired.'), 410

    max_dl = share['max_downloads']
    if max_dl is not None and int(max_dl) > 0 and int(share['download_count']) >= int(max_dl):
        deactivate_share(share['id'])
        log_share_access(share['id'], share['file_id'], 'access', 'denied', 'download_limit_reached', ip_address, user_agent)
        return render_template('share_error.html', error='Download limit reached.'), 403

    # Password check
    if share['password_hash']:
        if request.method == 'GET':
            return render_template('share_password.html', token=token)

        max_attempts = int(current_app.config.get('SHARE_PASSWORD_MAX_ATTEMPTS', 5))
        window_seconds = int(current_app.config.get('SHARE_PASSWORD_WINDOW_SECONDS', 600))
        attempt_count = count_share_password_attempts(share['id'], ip_address, window_seconds)
        if attempt_count >= max_attempts:
            oldest = get_oldest_attempt_in_window(share['id'], ip_address, window_seconds)
            wait_seconds = window_seconds
            if oldest and oldest['attempted_at']:
                oldest_dt = _coerce_datetime(oldest['attempted_at'])
                if oldest_dt is not None:
                    elapsed = (datetime.now() - oldest_dt).total_seconds()
                    wait_seconds = max(1, int(window_seconds - elapsed))
            wait_mins = max(1, math.ceil(wait_seconds / 60))
            log_share_access(
                share['id'],
                share['file_id'],
                'password_check',
                'denied',
                f'rate_limited_{wait_seconds}s',
                ip_address,
                user_agent,
            )
            flash(f'Too many password attempts. Try again in ~{wait_mins} minute(s).', 'danger')
            return render_template('share_password.html', token=token, is_locked=True, wait_seconds=wait_seconds), 429

        pwd = request.form.get('password','')
        if not bcrypt.checkpw(pwd.encode(), share['password_hash'].encode()):
            record_share_password_attempt(share['id'], ip_address)
            log_share_access(share['id'], share['file_id'], 'password_check', 'denied', 'wrong_password', ip_address, user_agent)
            flash('Incorrect password.','danger')
            return render_template('share_password.html', token=token)

        clear_share_password_attempts(share['id'], ip_address)

    if current_app.config.get('IS_VERCEL') and is_external_storage_configured():
        try:
            signed_url = create_signed_download_url(share['stored_name'], 300)
            increment_share_downloads(share['id'])
            log_share_access(share['id'], share['file_id'], 'download', 'success', 'direct_storage', ip_address, user_agent)
            if max_dl is not None and int(max_dl) > 0 and int(share['download_count']) + 1 >= int(max_dl):
                deactivate_share(share['id'])
            return render_template('client_file.html', signed_url=signed_url, key=share['encryption_key'], iv=share['iv'], filename=share['original_name'], mode='download', mime='application/octet-stream')
        except Exception:
            return render_template('share_error.html', error='Unable to access the shared file right now.'), 503

    import os
    key = base64.b64decode(share['encryption_key'])
    iv  = base64.b64decode(share['iv'])
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], share['stored_name'])
    with open(path,'rb') as fh:
        enc = fh.read()
    data = decrypt_file(enc, key, iv)
    increment_share_downloads(share['id'])
    log_share_access(share['id'], share['file_id'], 'download', 'success', f'bytes={len(data)}', ip_address, user_agent)

    if max_dl is not None and int(max_dl) > 0 and int(share['download_count']) + 1 >= int(max_dl):
        deactivate_share(share['id'])

    return send_file(io.BytesIO(data), download_name=share['original_name'], as_attachment=True)

@share_bp.route('/share/delete/<int:share_id>', methods=['POST'])
def delete_share_link(share_id):
    if 'user_id' not in session:
        return redirect(url_for('login.login'))
    delete_share(share_id, session['user_id'])
    flash('Share link deleted.','info')
    return redirect(url_for('encrypt.dashboard'))
