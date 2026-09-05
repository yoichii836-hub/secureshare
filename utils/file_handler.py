from flask import current_app
import io
import zipfile

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.',1)[1].lower() in current_app.config['ALLOWED_EXTENSIONS']

def get_file_extension(filename):
    return filename.rsplit('.',1)[-1].lower() if '.' in filename else ''

def is_previewable(filename):
    return get_file_extension(filename) in ['png','jpg','jpeg','gif','pdf','txt','webp']

def format_size(b):
    if b < 1024: return f'{b} B'
    if b < 1048576: return f'{b/1024:.1f} KB'
    return f'{b/1048576:.1f} MB'

FILE_ICONS = {
    'pdf':'📄','txt':'📝','docx':'📃','xlsx':'📊','pptx':'📑','csv':'📋',
    'png':'🖼️','jpg':'🖼️','jpeg':'🖼️','gif':'🎞️','webp':'🖼️',
    'zip':'🗜️','mp4':'🎬','mp3':'🎵',
}

def get_icon(filename):
    ext = get_file_extension(filename)
    return FILE_ICONS.get(ext, '📁')


def _is_zip_bytes(data: bytes) -> bool:
    return data.startswith(b'PK\x03\x04') or data.startswith(b'PK\x05\x06') or data.startswith(b'PK\x07\x08')


def _is_probably_text(data: bytes) -> bool:
    if not data:
        return True
    if b'\x00' in data:
        return False
    try:
        data.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False


def _office_doc_matches(ext: str, data: bytes) -> bool:
    if not _is_zip_bytes(data):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data), 'r') as zf:
            names = set(zf.namelist())
            if '[Content_Types].xml' not in names:
                return False
            if ext == 'docx':
                return any(n.startswith('word/') for n in names)
            if ext == 'xlsx':
                return any(n.startswith('xl/') for n in names)
            if ext == 'pptx':
                return any(n.startswith('ppt/') for n in names)
    except zipfile.BadZipFile:
        return False
    return False


def signature_matches_extension(ext: str, data: bytes) -> bool:
    ext = (ext or '').lower()
    if ext == 'pdf':
        return data.startswith(b'%PDF-')
    if ext == 'png':
        return data.startswith(b'\x89PNG\r\n\x1a\n')
    if ext in {'jpg', 'jpeg'}:
        return len(data) > 3 and data[:3] == b'\xff\xd8\xff'
    if ext == 'gif':
        return data.startswith(b'GIF87a') or data.startswith(b'GIF89a')
    if ext == 'zip':
        return _is_zip_bytes(data)
    if ext == 'mp3':
        return data.startswith(b'ID3') or (len(data) > 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0)
    if ext == 'mp4':
        return len(data) > 12 and data[4:8] == b'ftyp'
    if ext in {'docx', 'xlsx', 'pptx'}:
        return _office_doc_matches(ext, data)
    if ext in {'txt', 'csv'}:
        return _is_probably_text(data)
    return True


def validate_upload_content(filename: str, data: bytes):
    if not filename:
        return False, 'Invalid filename.'

    if not allowed_file(filename):
        return False, 'File type not allowed.'

    max_size = int(current_app.config.get('MAX_CONTENT_LENGTH', 100 * 1024 * 1024))
    if len(data) > max_size:
        return False, f'File too large. Max allowed is {max_size // (1024 * 1024)} MB.'

    ext = get_file_extension(filename)
    if not signature_matches_extension(ext, data):
        return False, 'File content does not match its extension.'

    return True, None
