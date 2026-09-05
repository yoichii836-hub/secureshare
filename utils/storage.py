import os
from urllib.parse import quote
import requests
from flask import current_app


def is_external_storage_configured():
    return bool(
        current_app.config.get('SUPABASE_URL')
        and current_app.config.get('SUPABASE_SERVICE_ROLE_KEY')
        and current_app.config.get('SUPABASE_BUCKET')
    )


def _headers():
    key = current_app.config['SUPABASE_SERVICE_ROLE_KEY']
    return {'Authorization': f'Bearer {key}', 'apikey': key}


def _object_url(path):
    base = current_app.config['SUPABASE_URL'].rstrip('/')
    bucket = quote(current_app.config['SUPABASE_BUCKET'], safe='')
    encoded_path = quote(path.lstrip('/'), safe='/')
    return f'{base}/storage/v1/object/{bucket}/{encoded_path}'


def create_signed_upload_url(path):
    if not is_external_storage_configured():
        raise RuntimeError('Persistent storage is not configured. Set SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY and SUPABASE_BUCKET.')
    url = f"{current_app.config['SUPABASE_URL'].rstrip('/')}/storage/v1/object/upload/sign/{quote(current_app.config['SUPABASE_BUCKET'], safe='')}/{quote(path.lstrip('/'), safe='/')}"
    response = requests.get(url, headers=_headers(), timeout=20)
    if not response.ok:
        raise RuntimeError(f'Supabase signed upload URL failed: {response.text[:300]}')
    payload = response.json()
    signed_url = payload.get('signedUrl') or payload.get('signedURL') or payload.get('url')
    if signed_url and signed_url.startswith('/'):
        signed_url = current_app.config['SUPABASE_URL'].rstrip('/') + '/storage/v1' + signed_url
    if not signed_url:
        raise RuntimeError('Supabase did not return a signed upload URL.')
    return signed_url


def create_signed_download_url(path, expires_in=300):
    if not is_external_storage_configured():
        raise RuntimeError('Persistent storage is not configured.')
    url = f"{current_app.config['SUPABASE_URL'].rstrip('/')}/storage/v1/object/sign/{quote(current_app.config['SUPABASE_BUCKET'], safe='')}/{quote(path.lstrip('/'), safe='/')}"
    response = requests.post(url, headers=_headers(), json={'expiresIn': int(expires_in)}, timeout=20)
    if not response.ok:
        raise RuntimeError(f'Supabase signed download URL failed: {response.text[:300]}')
    payload = response.json()
    signed = payload.get('signedURL') or payload.get('signedUrl') or payload.get('signed_url')
    if not signed:
        raise RuntimeError('Supabase did not return a signed download URL.')
    if signed.startswith('/'):
        signed = current_app.config['SUPABASE_URL'].rstrip('/') + '/storage/v1' + signed
    return signed


def upload_bytes(path, data, content_type='application/octet-stream'):
    if not is_external_storage_configured():
        os.makedirs(current_app.config['UPLOAD_FOLDER'], exist_ok=True)
        with open(os.path.join(current_app.config['UPLOAD_FOLDER'], path), 'wb') as fh:
            fh.write(data)
        return
    response = requests.post(_object_url(path), headers={**_headers(), 'Content-Type': content_type, 'x-upsert': 'false'}, data=data, timeout=120)
    if not response.ok:
        raise RuntimeError(f'Supabase upload failed: {response.text[:300]}')


def download_bytes(path):
    if not is_external_storage_configured():
        with open(os.path.join(current_app.config['UPLOAD_FOLDER'], path), 'rb') as fh:
            return fh.read()
    response = requests.get(_object_url(path), headers=_headers(), timeout=120)
    if not response.ok:
        raise FileNotFoundError(path)
    return response.content


def delete_object(path):
    if not path:
        return
    if not is_external_storage_configured():
        local = os.path.join(current_app.config['UPLOAD_FOLDER'], path)
        if os.path.exists(local):
            os.remove(local)
        return
    response = requests.post(f"{current_app.config['SUPABASE_URL'].rstrip('/')}/storage/v1/object/{quote(current_app.config['SUPABASE_BUCKET'], safe='')}", headers={**_headers(), 'Content-Type': 'application/json'}, json={'prefixes': [path.lstrip('/')]}, timeout=20)
    if not response.ok and response.status_code != 404:
        raise RuntimeError(f'Supabase delete failed: {response.text[:300]}')


def object_exists(path):
    if not is_external_storage_configured():
        return os.path.exists(os.path.join(current_app.config['UPLOAD_FOLDER'], path))
    response = requests.get(_object_url(path), headers={**_headers(), 'Range': 'bytes=0-0'}, timeout=20)
    return response.status_code in (200, 206)
