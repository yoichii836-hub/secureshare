import os, secrets, base64, io
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
from flask import (Blueprint, request, redirect, url_for, session, flash,
                   send_file, render_template, current_app, jsonify)
from werkzeug.utils import secure_filename
from database.db import (save_file_record, get_user_files, get_file_by_id,
                          delete_file_record, get_total_storage, get_file_type_stats,
                          get_upload_trend, get_recent_activity, get_unread_count,
                          increment_file_downloads, log_activity, add_notification,
                          get_notifications, mark_all_read, get_user_by_id,
                          get_recent_share_access_for_user, clear_activity_for_user,
                          delete_read_notifications, soft_delete_file_record,
                          get_deleted_files, get_deleted_file_by_id, restore_file_record,
                          get_quota_alert_level, set_quota_alert_level)
from utils.file_handler import allowed_file, get_file_extension, is_previewable, validate_upload_content
from utils.security import generate_file_key
from utils.storage import (create_signed_upload_url, create_signed_download_url, upload_bytes, download_bytes, delete_object, is_external_storage_configured, object_exists)

encrypt_bp = Blueprint('encrypt', __name__)

def encrypt_file_data(data: bytes, key: bytes, iv: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc    = cipher.encryptor()
    return enc.update(padded) + enc.finalize()

def make_thumbnail(file_data: bytes, ext: str) -> bytes | None:
    try:
        if ext in ['png','jpg','jpeg','gif','webp']:
            from PIL import Image
            img = Image.open(io.BytesIO(file_data))
            img.thumbnail((200, 200))
            buf = io.BytesIO()
            img.save(buf, format='PNG')
            return buf.getvalue()
        elif ext == 'pdf':
            import fitz
            doc  = fitz.open(stream=file_data, filetype='pdf')
            page = doc[0]
            pix  = page.get_pixmap(matrix=fitz.Matrix(0.5, 0.5))
            return pix.tobytes('png')
    except Exception as e:
        print(f"Thumbnail error: {e}")
    return None


def _quota_level_from_pct(pct: int, warn1: int, warn2: int) -> int:
    if pct >= warn2:
        return warn2
    if pct >= warn1:
        return warn1
    return 0


def _sync_quota_alert_state(user_id: int):
    limit = current_app.config['STORAGE_LIMIT']
    if limit <= 0:
        return
    warn1 = int(current_app.config['STORAGE_WARN_LEVEL_1'])
    warn2 = int(current_app.config['STORAGE_WARN_LEVEL_2'])
    storage = get_total_storage(user_id)
    pct = int((storage / limit) * 100)
    set_quota_alert_level(user_id, _quota_level_from_pct(pct, warn1, warn2))


@encrypt_bp.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login.login'))

    search  = request.args.get('q','').strip()
    view    = request.args.get('view','grid')
    files   = get_user_files(session['user_id'], search or None)
    storage = get_total_storage(session['user_id'])
    limit   = current_app.config['STORAGE_LIMIT']
    warn1   = int(current_app.config['STORAGE_WARN_LEVEL_1'])
    warn2   = int(current_app.config['STORAGE_WARN_LEVEL_2'])
    stats   = get_file_type_stats(session['user_id'])
    trend   = get_upload_trend(session['user_id'])
    activity= get_recent_activity(session['user_id'], 8)
    share_access = get_recent_share_access_for_user(session['user_id'], 8)
    deleted_files = get_deleted_files(session['user_id'])
    notifs  = get_notifications(session['user_id'], 10)
    unread  = get_unread_count(session['user_id'])
    user    = get_user_by_id(session['user_id'])

    trend_labels = [r['day'][-5:] for r in reversed(list(trend))]
    trend_values = [r['cnt'] for r in reversed(list(trend))]

    type_labels = [r['file_type'] or 'other' for r in stats]
    type_values = [r['cnt'] for r in stats]

    return render_template('dashboard.html',
        files=files, search=search, view=view,
        username=session.get('username'),
        email=session.get('email'),
        avatar_color=session.get('avatar_color','#2ea44f'),
        total_storage=storage,
        storage_limit=limit,
        storage_pct=min(int((storage/limit)*100),100),
        quota_warn_1=warn1,
        quota_warn_2=warn2,
        file_count=len(files),
        deleted_count=len(deleted_files),
        type_stats=stats,
        trend_labels=trend_labels,
        trend_values=trend_values,
        type_labels=type_labels,
        type_values=type_values,
        activity=activity,
        share_access=share_access,
        notifications=notifs,
        unread_count=unread,
        user=user,
    )

@encrypt_bp.route('/upload/prepare', methods=['POST'])
def prepare_upload():
    if 'user_id' not in session:
        return jsonify({'ok': False, 'error': 'Authentication required.'}), 401
    if not current_app.config.get('IS_VERCEL'):
        return jsonify({'ok': False, 'error': 'Direct upload is only used in Vercel mode.'}), 400
    if not is_external_storage_configured():
        return jsonify({'ok': False, 'error': 'Persistent storage is not configured. Add SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY and SUPABASE_BUCKET in Vercel.'}), 503

    payload = request.get_json(silent=True) or {}
    original_name = secure_filename((payload.get('name') or '').strip())
    file_size = int(payload.get('size') or 0)
    ext = get_file_extension(original_name)
    if not original_name or not allowed_file(original_name):
        return jsonify({'ok': False, 'error': 'File type not allowed.'}), 400
    if file_size <= 0 or file_size > int(current_app.config['MAX_CONTENT_LENGTH']):
        return jsonify({'ok': False, 'error': 'File too large. Max allowed is 100 MB.'}), 400

    storage_used = get_total_storage(session['user_id'])
    if storage_used + file_size > int(current_app.config['STORAGE_LIMIT']):
        return jsonify({'ok': False, 'error': 'Storage limit exceeded.'}), 400

    key = generate_file_key()
    iv = secrets.token_bytes(16)
    stored_name = f"{secrets.token_hex(16)}.enc"
    try:
        signed_url = create_signed_upload_url(stored_name)
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 503

    session['pending_upload'] = {
        'stored_name': stored_name,
        'original_name': original_name,
        'file_size': file_size,
        'file_type': ext,
        'encryption_key': base64.b64encode(key).decode(),
        'iv': base64.b64encode(iv).decode(),
    }
    session.modified = True
    return jsonify({
        'ok': True,
        'stored_name': stored_name,
        'signed_url': signed_url,
        'key': base64.b64encode(key).decode(),
        'iv': base64.b64encode(iv).decode(),
    })


@encrypt_bp.route('/upload/complete', methods=['POST'])
def complete_upload():
    if 'user_id' not in session:
        return jsonify({'ok': False, 'error': 'Authentication required.'}), 401
    pending = session.get('pending_upload')
    if not pending:
        return jsonify({'ok': False, 'error': 'Upload session expired. Please try again.'}), 400
    payload = request.get_json(silent=True) or {}
    if payload.get('stored_name') != pending['stored_name']:
        return jsonify({'ok': False, 'error': 'Invalid upload token.'}), 400
    if not object_exists(pending['stored_name']):
        return jsonify({'ok': False, 'error': 'Uploaded object was not found in storage.'}), 400

    save_file_record(session['user_id'], pending['original_name'], pending['stored_name'], pending['file_size'], pending['file_type'], pending['encryption_key'], pending['iv'], None)
    projected_storage = get_total_storage(session['user_id'])
    warn1 = int(current_app.config['STORAGE_WARN_LEVEL_1'])
    warn2 = int(current_app.config['STORAGE_WARN_LEVEL_2'])
    projected_pct = int((projected_storage / int(current_app.config['STORAGE_LIMIT'])) * 100)
    current_level = get_quota_alert_level(session['user_id'])
    next_level = _quota_level_from_pct(projected_pct, warn1, warn2)
    if next_level > current_level and next_level > 0:
        add_notification(session['user_id'], '🚨 Storage Critical' if next_level >= warn2 else '⚠️ Storage Warning', f'You have used {projected_pct}% of your storage.', 'warning')
    set_quota_alert_level(session['user_id'], next_level)
    log_activity(session['user_id'], 'upload', f"Uploaded: {pending['original_name']}")
    add_notification(session['user_id'], '📤 File Uploaded', f"\"{pending['original_name']}\" was encrypted and uploaded successfully.", 'success')
    session.pop('pending_upload', None)
    return jsonify({'ok': True})


@encrypt_bp.route('/upload', methods=['POST'])
def upload():
    if 'user_id' not in session:
        return redirect(url_for('login.login'))

    f = request.files.get('file')
    if not f or f.filename == '':
        flash('No file selected.','danger')
        return redirect(url_for('encrypt.dashboard'))

    if not allowed_file(f.filename):
        flash('File type not allowed.','danger')
        return redirect(url_for('encrypt.dashboard'))

    filename  = secure_filename(f.filename)
    file_data = f.read()

    is_valid, error_msg = validate_upload_content(filename, file_data)
    if not is_valid:
        flash(error_msg, 'danger')
        return redirect(url_for('encrypt.dashboard'))

    file_size = len(file_data)
    ext       = get_file_extension(filename)

    storage_used = get_total_storage(session['user_id'])
    storage_limit = int(current_app.config['STORAGE_LIMIT'])
    projected_storage = storage_used + file_size

    if projected_storage > storage_limit:
        flash('Storage limit exceeded. Please delete or restore fewer files before uploading.', 'danger')
        return redirect(url_for('encrypt.dashboard'))

    warn1 = int(current_app.config['STORAGE_WARN_LEVEL_1'])
    warn2 = int(current_app.config['STORAGE_WARN_LEVEL_2'])
    projected_pct = int((projected_storage / storage_limit) * 100)
    current_level = get_quota_alert_level(session['user_id'])
    next_level = _quota_level_from_pct(projected_pct, warn1, warn2)

    key = generate_file_key()
    iv  = secrets.token_bytes(16)
    enc_data = encrypt_file_data(file_data, key, iv)

    stored_name = secrets.token_hex(16) + '.enc'
    upload_bytes(stored_name, enc_data, 'application/octet-stream')

    # Thumbnail
    thumb_name = None
    thumb_data = make_thumbnail(file_data, ext)
    if thumb_data:
        thumb_name = 'thumb_' + secrets.token_hex(8) + '.png'
        upload_bytes(thumb_name, thumb_data, 'image/png')

    save_file_record(session['user_id'], filename, stored_name, file_size, ext,
                     base64.b64encode(key).decode(), base64.b64encode(iv).decode(), thumb_name)

    if next_level > current_level and next_level > 0:
        if next_level >= warn2:
            add_notification(session['user_id'], '🚨 Storage Critical', f'You have used {projected_pct}% of your storage.', 'warning')
        else:
            add_notification(session['user_id'], '⚠️ Storage Warning', f'You have used {projected_pct}% of your storage.', 'warning')
    set_quota_alert_level(session['user_id'], next_level)

    log_activity(session['user_id'], 'upload', f'Uploaded: {filename}')
    add_notification(session['user_id'], '📤 File Uploaded', f'"{filename}" was encrypted and uploaded successfully.', 'success')

    flash(f'✅ "{filename}" encrypted & uploaded!','success')
    return redirect(url_for('encrypt.dashboard'))

@encrypt_bp.route('/download/<int:file_id>')
def download(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login.login'))
    rec = get_file_by_id(file_id, session['user_id'])
    if not rec:
        flash('File not found.','danger')
        return redirect(url_for('encrypt.dashboard'))

    if current_app.config.get('IS_VERCEL') and is_external_storage_configured():
        try:
            signed_url = create_signed_download_url(rec['stored_name'], 300)
            increment_file_downloads(file_id)
            log_activity(session['user_id'], 'download', f'Downloaded: {rec["original_name"]}')
            return render_template('client_file.html', signed_url=signed_url, key=rec['encryption_key'], iv=rec['iv'], filename=rec['original_name'], mode='download', mime='application/octet-stream')
        except Exception:
            flash('Unable to access secure storage right now.', 'danger')
            return redirect(url_for('encrypt.dashboard'))

    from encryption.decrypt import decrypt_file
    key = base64.b64decode(rec['encryption_key'])
    iv  = base64.b64decode(rec['iv'])
    enc = download_bytes(rec['stored_name'])
    data = decrypt_file(enc, key, iv)
    increment_file_downloads(file_id)
    log_activity(session['user_id'], 'download', f'Downloaded: {rec["original_name"]}')
    return send_file(io.BytesIO(data), download_name=rec['original_name'], as_attachment=True)

@encrypt_bp.route('/preview/<int:file_id>')
def preview(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login.login'))
    rec = get_file_by_id(file_id, session['user_id'])
    if not rec:
        flash('File not found.','danger')
        return redirect(url_for('encrypt.dashboard'))

    ext = (rec['file_type'] or '').lower()
    if not is_previewable(rec['original_name']):
        flash('Preview not available.','warning')
        return redirect(url_for('encrypt.dashboard'))

    if current_app.config.get('IS_VERCEL') and is_external_storage_configured():
        try:
            signed_url = create_signed_download_url(rec['stored_name'], 300)
            mime_map = {'png':'image/png','jpg':'image/jpeg','jpeg':'image/jpeg','gif':'image/gif','pdf':'application/pdf','txt':'text/plain','webp':'image/webp'}
            return render_template('client_file.html', signed_url=signed_url, key=rec['encryption_key'], iv=rec['iv'], filename=rec['original_name'], mode='preview', mime=mime_map.get(ext,'application/octet-stream'))
        except Exception:
            flash('Unable to access secure storage right now.', 'danger')
            return redirect(url_for('encrypt.dashboard'))

    from encryption.decrypt import decrypt_file
    key = base64.b64decode(rec['encryption_key'])
    iv  = base64.b64decode(rec['iv'])
    enc = download_bytes(rec['stored_name'])
    data = decrypt_file(enc, key, iv)

    mime_map = {'png':'image/png','jpg':'image/jpeg','jpeg':'image/jpeg','gif':'image/gif',
                'pdf':'application/pdf','txt':'text/plain','webp':'image/webp'}
    mime = mime_map.get(ext,'application/octet-stream')
    return send_file(io.BytesIO(data), mimetype=mime, as_attachment=False)

@encrypt_bp.route('/thumbnail/<int:file_id>')
def thumbnail(file_id):
    if 'user_id' not in session:
        return ('', 403)
    rec = get_file_by_id(file_id, session['user_id'])
    if not rec or not rec['thumbnail_name']:
        return ('', 404)
    try:
        if is_external_storage_configured() and current_app.config.get('IS_VERCEL'):
            return redirect(create_signed_download_url(rec['thumbnail_name'], 300))
        thumb_path = os.path.join(current_app.config['UPLOAD_FOLDER'], rec['thumbnail_name'])
        if not os.path.exists(thumb_path):
            return ('', 404)
        return send_file(thumb_path, mimetype='image/png')
    except Exception:
        return ('', 404)

@encrypt_bp.route('/delete/<int:file_id>', methods=['POST'])
def delete(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login.login'))
    rec = get_file_by_id(file_id, session['user_id'])
    if not rec:
        flash('File not found.','danger')
        return redirect(url_for('encrypt.dashboard'))

    soft_delete_file_record(file_id, session['user_id'])
    _sync_quota_alert_state(session['user_id'])
    log_activity(session['user_id'], 'delete', f'Moved to trash: {rec["original_name"]}')
    flash('🗑️ File moved to trash.','success')
    return redirect(url_for('encrypt.dashboard'))

@encrypt_bp.route('/trash')
def trash():
    if 'user_id' not in session:
        return redirect(url_for('login.login'))

    files = get_deleted_files(session['user_id'])
    return render_template('trash.html',
        files=files,
        username=session.get('username'),
        email=session.get('email'),
        avatar_color=session.get('avatar_color','#2ea44f'),
    )

@encrypt_bp.route('/restore/<int:file_id>', methods=['POST'])
def restore(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login.login'))

    rec = get_deleted_file_by_id(file_id, session['user_id'])
    if not rec:
        flash('File not found in trash.','danger')
        return redirect(url_for('encrypt.trash'))

    restore_file_record(file_id, session['user_id'])
    _sync_quota_alert_state(session['user_id'])
    log_activity(session['user_id'], 'restore', f'Restored: {rec["original_name"]}')
    flash('♻️ File restored successfully.','success')
    return redirect(url_for('encrypt.trash'))

@encrypt_bp.route('/delete-permanent/<int:file_id>', methods=['POST'])
def delete_permanent(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login.login'))

    rec = get_deleted_file_by_id(file_id, session['user_id'])
    if not rec:
        flash('File not found in trash.','danger')
        return redirect(url_for('encrypt.trash'))

    for fn in [rec['stored_name'], rec['thumbnail_name']]:
        if fn:
            try:
                delete_object(fn)
            except Exception:
                pass

    delete_file_record(file_id, session['user_id'])
    _sync_quota_alert_state(session['user_id'])
    log_activity(session['user_id'], 'delete_permanent', f'Permanently deleted: {rec["original_name"]}')
    flash('❌ File permanently deleted.','info')
    return redirect(url_for('encrypt.trash'))

@encrypt_bp.route('/notifications/read', methods=['POST'])
def mark_notifications_read():
    if 'user_id' not in session: return jsonify({'ok':False})
    mark_all_read(session['user_id'])
    cleared = delete_read_notifications(session['user_id'])
    return jsonify({'ok':True, 'cleared': cleared})

@encrypt_bp.route('/activity/clear', methods=['POST'])
def clear_recent_activity():
    if 'user_id' not in session:
        return redirect(url_for('login.login'))

    clear_activity_for_user(session['user_id'])
    flash('🧹 Recent activity cleared.','info')
    return redirect(url_for('encrypt.dashboard'))
