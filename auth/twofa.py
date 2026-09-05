import hmac, hashlib, time, base64, struct, secrets, io
from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from database.db import get_user_by_id, enable_2fa, disable_2fa, log_activity

twofa_bp = Blueprint('twofa', __name__)

def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()

def get_totp(secret, interval=30):
    key    = base64.b32decode(secret.upper())
    counter = struct.pack('>Q', int(time.time()) // interval)
    mac    = hmac.new(key, counter, hashlib.sha1).digest()
    offset = mac[-1] & 0x0f
    code   = struct.unpack('>I', mac[offset:offset+4])[0] & 0x7fffffff
    return str(code % 1000000).zfill(6)

def verify_totp(secret, token):
    # Check current and adjacent windows for clock drift
    for delta in [-1, 0, 1]:
        key     = base64.b32decode(secret.upper())
        counter = struct.pack('>Q', int(time.time()) // 30 + delta)
        mac     = hmac.new(key, counter, hashlib.sha1).digest()
        offset  = mac[-1] & 0x0f
        code    = struct.unpack('>I', mac[offset:offset+4])[0] & 0x7fffffff
        if str(code % 1000000).zfill(6) == str(token).zfill(6):
            return True
    return False

def generate_qr_code(username, secret):
    try:
        import qrcode
        uri = f"otpauth://totp/SecureShare:{username}?secret={secret}&issuer=SecureShare"
        qr  = qrcode.QRCode(box_size=6, border=2)
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#2ea44f", back_color="#0d1117")
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        return base64.b64encode(buf.getvalue()).decode()
    except Exception as e:
        print(f"QR error: {e}")
        return None

@twofa_bp.route('/2fa/setup', methods=['GET','POST'])
def setup_2fa():
    if 'user_id' not in session:
        return redirect(url_for('login.login'))
    user   = get_user_by_id(session['user_id'])
    secret = session.get('twofa_setup_secret') or generate_totp_secret()
    session['twofa_setup_secret'] = secret
    qr_b64 = generate_qr_code(user['username'], secret)

    if request.method == 'POST':
        token = request.form.get('token','').replace(' ','')
        if verify_totp(secret, token):
            enable_2fa(user['id'], secret)
            session.pop('twofa_setup_secret', None)
            log_activity(user['id'], '2fa_enabled', '2FA enabled')
            flash('🛡️ Two-Factor Authentication enabled!','success')
            return redirect(url_for('encrypt.dashboard'))
        else:
            flash('Invalid code. Please try again.','danger')

    return render_template('twofa_setup.html', secret=secret, qr_b64=qr_b64)

@twofa_bp.route('/2fa/verify', methods=['GET','POST'])
def verify_2fa():
    if 'pending_2fa_user_id' not in session:
        return redirect(url_for('login.login'))

    if request.method == 'POST':
        token   = request.form.get('token','').replace(' ','')
        user_id = session['pending_2fa_user_id']
        user    = get_user_by_id(user_id)

        if verify_totp(user['twofa_secret'], token):
            session.clear()
            session['user_id']      = user['id']
            session['username']     = user['username']
            session['email']        = user['email']
            session['avatar_color'] = user['avatar_color']
            log_activity(user['id'], 'login_2fa', '2FA login success')
            flash(f'Welcome back, {user["username"]}! 👋','success')
            return redirect(url_for('encrypt.dashboard'))
        else:
            flash('Invalid 2FA code.','danger')

    return render_template('twofa_verify.html')

@twofa_bp.route('/2fa/disable', methods=['POST'])
def disable_2fa_route():
    if 'user_id' not in session:
        return redirect(url_for('login.login'))
    disable_2fa(session['user_id'])
    log_activity(session['user_id'], '2fa_disabled', '2FA disabled')
    flash('2FA has been disabled.','warning')
    return redirect(url_for('encrypt.dashboard'))
