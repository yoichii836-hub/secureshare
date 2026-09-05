import os
import re
import sqlite3
from datetime import datetime, timedelta
from flask import g, current_app

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
except ImportError:
    psycopg2 = None
    RealDictCursor = None


class _CursorAdapter:
    def __init__(self, cursor, postgres=False):
        self.cursor = cursor
        self.postgres = postgres

    def fetchone(self):
        row = self.cursor.fetchone()
        return row

    def fetchall(self):
        return self.cursor.fetchall()

    @property
    def rowcount(self):
        return self.cursor.rowcount


class _ConnectionAdapter:
    def __init__(self, conn, postgres=False):
        self.conn = conn
        self.postgres = postgres

    def execute(self, query, params=()):
        query = _adapt_query(query) if self.postgres else query
        if self.postgres:
            cur = self.conn.cursor(cursor_factory=RealDictCursor)
        else:
            cur = self.conn.cursor()
        cur.execute(query, tuple(params or ()))
        return _CursorAdapter(cur, self.postgres)

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def close(self):
        self.conn.close()


def _adapt_query(query):
    query = query.replace('strftime(\'%Y-%m-%d\', uploaded_at)', "TO_CHAR(uploaded_at, 'YYYY-MM-DD')")
    query = query.replace("datetime('now', '+24 hours')", "CURRENT_TIMESTAMP + INTERVAL '24 hours'")
    query = query.replace("datetime('now')", 'CURRENT_TIMESTAMP')
    query = re.sub(r"datetime\('now', '-' \|\| \? \|\| ' seconds'\)", "CURRENT_TIMESTAMP - (%s * INTERVAL '1 second')", query)
    query = query.replace('?', '%s')
    return query


def _using_postgres():
    return bool(current_app.config.get('DATABASE_URL'))


def get_db():
    if 'db' in g:
        return g.db
    if _using_postgres():
        if psycopg2 is None:
            raise RuntimeError('PostgreSQL support requires psycopg2-binary. Install requirements.txt.')
        g.db = _ConnectionAdapter(psycopg2.connect(current_app.config['DATABASE_URL']), postgres=True)
    else:
        conn = sqlite3.connect(current_app.config['DATABASE'], detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        g.db = _ConnectionAdapter(conn, postgres=False)
    return g.db


def close_db(_error=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def _column_exists(db, table_name, column_name):
    if _using_postgres():
        row = db.execute(
            "SELECT 1 FROM information_schema.columns WHERE table_name=? AND column_name=?",
            (table_name, column_name),
        ).fetchone()
        return row is not None
    cols = db.execute(f'PRAGMA table_info({table_name})').fetchall()
    return any(c['name'] == column_name for c in cols)


def _ensure_schema_migrations(db):
    if _using_postgres():
        db.execute('ALTER TABLE shared_files ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP')
        db.execute('ALTER TABLE shared_files ADD COLUMN IF NOT EXISTS download_count INTEGER DEFAULT 0')
        db.execute('ALTER TABLE shared_files ADD COLUMN IF NOT EXISTS max_downloads INTEGER DEFAULT 10')
        db.execute('ALTER TABLE shared_files ADD COLUMN IF NOT EXISTS is_active INTEGER DEFAULT 1')
        db.execute('ALTER TABLE files ADD COLUMN IF NOT EXISTS is_deleted INTEGER DEFAULT 0')
        db.execute('ALTER TABLE files ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP')
        return
    if not _column_exists(db, 'shared_files', 'expires_at'):
        db.execute('ALTER TABLE shared_files ADD COLUMN expires_at TIMESTAMP')
        db.execute("UPDATE shared_files SET expires_at=datetime('now', '+24 hours') WHERE expires_at IS NULL")
    if not _column_exists(db, 'shared_files', 'download_count'):
        db.execute('ALTER TABLE shared_files ADD COLUMN download_count INTEGER DEFAULT 0')
    if not _column_exists(db, 'shared_files', 'max_downloads'):
        db.execute('ALTER TABLE shared_files ADD COLUMN max_downloads INTEGER DEFAULT 10')
    if not _column_exists(db, 'shared_files', 'is_active'):
        db.execute('ALTER TABLE shared_files ADD COLUMN is_active INTEGER DEFAULT 1')
    if not _column_exists(db, 'files', 'is_deleted'):
        db.execute('ALTER TABLE files ADD COLUMN is_deleted INTEGER DEFAULT 0')
    if not _column_exists(db, 'files', 'deleted_at'):
        db.execute('ALTER TABLE files ADD COLUMN deleted_at TIMESTAMP')


def init_db():
    db = get_db()
    if _using_postgres():
        statements = [
            '''CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, is_verified INTEGER DEFAULT 0, verification_token TEXT, twofa_secret TEXT, twofa_enabled INTEGER DEFAULT 0, avatar_color TEXT DEFAULT '#2ea44f', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS files (id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), original_name TEXT NOT NULL, stored_name TEXT NOT NULL, file_size BIGINT NOT NULL, file_type TEXT, thumbnail_name TEXT, encryption_key TEXT NOT NULL, iv TEXT NOT NULL, download_count INTEGER DEFAULT 0, is_deleted INTEGER DEFAULT 0, deleted_at TIMESTAMP, uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS shared_files (id SERIAL PRIMARY KEY, file_id INTEGER NOT NULL REFERENCES files(id), shared_by INTEGER NOT NULL REFERENCES users(id), shared_with_email TEXT, share_token TEXT UNIQUE NOT NULL, expires_at TIMESTAMP NOT NULL, download_count INTEGER DEFAULT 0, max_downloads INTEGER DEFAULT 10, is_active INTEGER DEFAULT 1, is_public INTEGER DEFAULT 1, password_hash TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS notifications (id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL, message TEXT NOT NULL, type TEXT DEFAULT 'info', is_read INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS activity_log (id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), action TEXT NOT NULL, details TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS share_access_log (id SERIAL PRIMARY KEY, share_id INTEGER NOT NULL REFERENCES shared_files(id), file_id INTEGER NOT NULL REFERENCES files(id), action TEXT NOT NULL, status TEXT DEFAULT 'success', details TEXT, ip_address TEXT, user_agent TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS share_password_attempts (id SERIAL PRIMARY KEY, share_id INTEGER NOT NULL REFERENCES shared_files(id), ip_address TEXT NOT NULL, attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS user_quota_alert_state (user_id INTEGER PRIMARY KEY REFERENCES users(id), last_level INTEGER DEFAULT 0, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
            '''CREATE TABLE IF NOT EXISTS user_sessions (id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), session_token TEXT UNIQUE NOT NULL, ip_address TEXT, user_agent TEXT, device_name TEXT, last_active TIMESTAMP DEFAULT CURRENT_TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, is_active INTEGER DEFAULT 1)''',
        ]
        for statement in statements:
            db.execute(statement)
    else:
        os.makedirs(os.path.dirname(current_app.config['DATABASE']), exist_ok=True)
        statements = ['''CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, is_verified INTEGER DEFAULT 0, verification_token TEXT, twofa_secret TEXT, twofa_enabled INTEGER DEFAULT 0, avatar_color TEXT DEFAULT '#2ea44f', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''',
        '''CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, original_name TEXT NOT NULL, stored_name TEXT NOT NULL, file_size INTEGER NOT NULL, file_type TEXT, thumbnail_name TEXT, encryption_key TEXT NOT NULL, iv TEXT NOT NULL, download_count INTEGER DEFAULT 0, is_deleted INTEGER DEFAULT 0, deleted_at TIMESTAMP, uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (user_id) REFERENCES users(id))''',
        '''CREATE TABLE IF NOT EXISTS shared_files (id INTEGER PRIMARY KEY AUTOINCREMENT, file_id INTEGER NOT NULL, shared_by INTEGER NOT NULL, shared_with_email TEXT, share_token TEXT UNIQUE NOT NULL, expires_at TIMESTAMP NOT NULL, download_count INTEGER DEFAULT 0, max_downloads INTEGER DEFAULT 10, is_active INTEGER DEFAULT 1, is_public INTEGER DEFAULT 1, password_hash TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (file_id) REFERENCES files(id), FOREIGN KEY (shared_by) REFERENCES users(id))''',
        '''CREATE TABLE IF NOT EXISTS notifications (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL, type TEXT DEFAULT 'info', is_read INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (user_id) REFERENCES users(id))''',
        '''CREATE TABLE IF NOT EXISTS activity_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, action TEXT NOT NULL, details TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (user_id) REFERENCES users(id))''',
        '''CREATE TABLE IF NOT EXISTS share_access_log (id INTEGER PRIMARY KEY AUTOINCREMENT, share_id INTEGER NOT NULL, file_id INTEGER NOT NULL, action TEXT NOT NULL, status TEXT DEFAULT 'success', details TEXT, ip_address TEXT, user_agent TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (share_id) REFERENCES shared_files(id), FOREIGN KEY (file_id) REFERENCES files(id))''',
        '''CREATE TABLE IF NOT EXISTS share_password_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, share_id INTEGER NOT NULL, ip_address TEXT NOT NULL, attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (share_id) REFERENCES shared_files(id))''',
        '''CREATE TABLE IF NOT EXISTS user_quota_alert_state (user_id INTEGER PRIMARY KEY, last_level INTEGER DEFAULT 0, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (user_id) REFERENCES users(id))''',
        '''CREATE TABLE IF NOT EXISTS user_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, session_token TEXT UNIQUE NOT NULL, ip_address TEXT, user_agent TEXT, device_name TEXT, last_active TIMESTAMP DEFAULT CURRENT_TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, is_active INTEGER DEFAULT 1, FOREIGN KEY (user_id) REFERENCES users(id))''']
        for statement in statements:
            db.execute(statement)
    _ensure_schema_migrations(db)
    db.commit()

# ---- Users ----
def get_user_by_username(u): return get_db().execute('SELECT * FROM users WHERE username=?',(u,)).fetchone()
def get_user_by_email(e): return get_db().execute('SELECT * FROM users WHERE email=?',(e,)).fetchone()
def get_user_by_id(i): return get_db().execute('SELECT * FROM users WHERE id=?',(i,)).fetchone()
def get_user_by_token(t): return get_db().execute('SELECT * FROM users WHERE verification_token=?',(t,)).fetchone()

def create_user(username,email,password_hash,token,color='#2ea44f'):
    db=get_db(); db.execute('INSERT INTO users (username,email,password_hash,verification_token,avatar_color) VALUES (?,?,?,?,?)',(username,email,password_hash,token,color)); db.commit()
def verify_user(user_id):
    db=get_db(); db.execute('UPDATE users SET is_verified=1, verification_token=NULL WHERE id=?',(user_id,)); db.commit()
def enable_2fa(user_id,secret):
    db=get_db(); db.execute('UPDATE users SET twofa_secret=?, twofa_enabled=1 WHERE id=?',(secret,user_id)); db.commit()
def disable_2fa(user_id):
    db=get_db(); db.execute('UPDATE users SET twofa_secret=NULL, twofa_enabled=0 WHERE id=?',(user_id,)); db.commit()

# ---- Files ----
def save_file_record(user_id,original_name,stored_name,file_size,file_type,enc_key,iv,thumb=None):
    db=get_db(); db.execute('INSERT INTO files (user_id,original_name,stored_name,file_size,file_type,encryption_key,iv,thumbnail_name) VALUES (?,?,?,?,?,?,?,?)',(user_id,original_name,stored_name,file_size,file_type,enc_key,iv,thumb)); db.commit()
def get_user_files(user_id,search=None):
    db=get_db()
    if search: return db.execute("SELECT * FROM files WHERE user_id=? AND is_deleted=0 AND original_name LIKE ? ORDER BY uploaded_at DESC",(user_id,f'%{search}%')).fetchall()
    return db.execute('SELECT * FROM files WHERE user_id=? AND is_deleted=0 ORDER BY uploaded_at DESC',(user_id,)).fetchall()
def get_file_by_id(file_id,user_id): return get_db().execute('SELECT * FROM files WHERE id=? AND user_id=? AND is_deleted=0',(file_id,user_id)).fetchone()
def get_file_by_id_only(file_id): return get_db().execute('SELECT * FROM files WHERE id=? AND is_deleted=0',(file_id,)).fetchone()
def get_deleted_file_by_id(file_id,user_id): return get_db().execute('SELECT * FROM files WHERE id=? AND user_id=? AND is_deleted=1',(file_id,user_id)).fetchone()
def get_deleted_files(user_id): return get_db().execute('SELECT * FROM files WHERE user_id=? AND is_deleted=1 ORDER BY deleted_at DESC',(user_id,)).fetchall()
def soft_delete_file_record(file_id,user_id):
    db=get_db(); db.execute("UPDATE files SET is_deleted=1, deleted_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=? AND is_deleted=0",(file_id,user_id)); db.commit()
def restore_file_record(file_id,user_id):
    db=get_db(); db.execute('UPDATE files SET is_deleted=0, deleted_at=NULL WHERE id=? AND user_id=? AND is_deleted=1',(file_id,user_id)); db.commit()
def delete_file_record(file_id,user_id):
    db=get_db(); db.execute('DELETE FROM files WHERE id=? AND user_id=?',(file_id,user_id)); db.commit()
def increment_file_downloads(file_id):
    db=get_db(); db.execute('UPDATE files SET download_count=download_count+1 WHERE id=?',(file_id,)); db.commit()
def get_total_storage(user_id):
    r=get_db().execute('SELECT SUM(file_size) as t FROM files WHERE user_id=? AND is_deleted=0',(user_id,)).fetchone(); return r['t'] or 0
def get_file_type_stats(user_id): return get_db().execute("SELECT file_type, COUNT(*) as cnt, SUM(file_size) as total_size FROM files WHERE user_id=? AND is_deleted=0 GROUP BY file_type",(user_id,)).fetchall()
def get_upload_trend(user_id): return get_db().execute("SELECT strftime('%Y-%m-%d', uploaded_at) as day, COUNT(*) as cnt FROM files WHERE user_id=? AND is_deleted=0 GROUP BY day ORDER BY day DESC LIMIT 14",(user_id,)).fetchall()

# ---- Shares ----
def save_share_token(file_id,shared_by,token,expires_at,max_dl,shared_with_email=None,pwd_hash=None,is_public=1):
    db=get_db(); max_dl_value=None if max_dl is None or int(max_dl)<=0 else int(max_dl); db.execute('INSERT INTO shared_files (file_id,shared_by,share_token,expires_at,max_downloads,shared_with_email,password_hash,is_public) VALUES (?,?,?,?,?,?,?,?)',(file_id,shared_by,token,expires_at,max_dl_value,shared_with_email,pwd_hash,is_public)); db.commit()
def get_shared_file_by_token(token): return get_db().execute('''SELECT sf.*, f.original_name, f.stored_name, f.encryption_key, f.iv, f.file_size, f.file_type FROM shared_files sf JOIN files f ON sf.file_id=f.id WHERE sf.share_token=? AND f.is_deleted=0''',(token,)).fetchone()
def increment_share_downloads(share_id):
    db=get_db(); db.execute('UPDATE shared_files SET download_count=download_count+1 WHERE id=?',(share_id,)); db.commit()
def deactivate_share(share_id):
    db=get_db(); db.execute('UPDATE shared_files SET is_active=0 WHERE id=?',(share_id,)); db.commit()
def deactivate_expired_shares():
    db=get_db(); db.execute("UPDATE shared_files SET is_active=0 WHERE is_active=1 AND expires_at IS NOT NULL AND expires_at < datetime('now')"); db.commit()
def get_file_shares(file_id,user_id): return get_db().execute('SELECT * FROM shared_files WHERE file_id=? AND shared_by=? ORDER BY created_at DESC',(file_id,user_id)).fetchall()
def delete_share(share_id,user_id):
    db=get_db(); db.execute('DELETE FROM shared_files WHERE id=? AND shared_by=?',(share_id,user_id)); db.commit()
def log_share_access(share_id,file_id,action,status='success',details=None,ip_address=None,user_agent=None):
    db=get_db(); db.execute('''INSERT INTO share_access_log (share_id,file_id,action,status,details,ip_address,user_agent) VALUES (?,?,?,?,?,?,?)''',(share_id,file_id,action,status,details,ip_address,user_agent)); db.commit()
def get_recent_share_access_for_user(user_id,limit=10): return get_db().execute('''SELECT sal.*, f.original_name FROM share_access_log sal JOIN shared_files sf ON sal.share_id=sf.id JOIN files f ON sal.file_id=f.id WHERE sf.shared_by=? ORDER BY sal.created_at DESC LIMIT ?''',(user_id,limit)).fetchall()
def record_share_password_attempt(share_id,ip_address):
    db=get_db(); db.execute('INSERT INTO share_password_attempts (share_id,ip_address) VALUES (?,?)',(share_id,ip_address)); db.commit()
def count_share_password_attempts(share_id,ip_address,window_seconds=600):
    return get_db().execute("SELECT COUNT(*) as c FROM share_password_attempts WHERE share_id=? AND ip_address=? AND attempted_at >= datetime('now', '-' || ? || ' seconds')",(share_id,ip_address,int(window_seconds))).fetchone()['c']
def get_oldest_attempt_in_window(share_id,ip_address,window_seconds=600):
    return get_db().execute("SELECT attempted_at FROM share_password_attempts WHERE share_id=? AND ip_address=? AND attempted_at >= datetime('now', '-' || ? || ' seconds') ORDER BY attempted_at ASC LIMIT 1",(share_id,ip_address,int(window_seconds))).fetchone()
def clear_share_password_attempts(share_id,ip_address):
    db=get_db(); db.execute('DELETE FROM share_password_attempts WHERE share_id=? AND ip_address=?',(share_id,ip_address)); db.commit()

# ---- Quota ----
def get_quota_alert_level(user_id):
    row=get_db().execute('SELECT last_level FROM user_quota_alert_state WHERE user_id=?',(user_id,)).fetchone(); return int(row['last_level']) if row else 0
def set_quota_alert_level(user_id,level):
    db=get_db(); db.execute('''INSERT INTO user_quota_alert_state (user_id,last_level,updated_at) VALUES (?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET last_level=excluded.last_level, updated_at=CURRENT_TIMESTAMP''',(user_id,int(level))); db.commit()

# ---- Notifications ----
def add_notification(user_id,title,message,ntype='info'):
    db=get_db(); db.execute('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)',(user_id,title,message,ntype)); db.commit()
def get_notifications(user_id,limit=20): return get_db().execute('SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT ?',(user_id,limit)).fetchall()
def get_unread_count(user_id): return get_db().execute('SELECT COUNT(*) as c FROM notifications WHERE user_id=? AND is_read=0',(user_id,)).fetchone()['c']
def mark_all_read(user_id):
    db=get_db(); db.execute('UPDATE notifications SET is_read=1 WHERE user_id=?',(user_id,)); db.commit()
def delete_read_notifications(user_id):
    db=get_db(); cur=db.execute('DELETE FROM notifications WHERE user_id=? AND is_read=1',(user_id,)); db.commit(); return cur.rowcount

# ---- Activity ----
def log_activity(user_id,action,details=None):
    db=get_db(); db.execute('INSERT INTO activity_log (user_id,action,details) VALUES (?,?,?)',(user_id,action,details)); db.commit()
def get_recent_activity(user_id,limit=10): return get_db().execute('SELECT * FROM activity_log WHERE user_id=? ORDER BY created_at DESC LIMIT ?',(user_id,limit)).fetchall()
def clear_activity_for_user(user_id):
    db=get_db(); db.execute('DELETE FROM activity_log WHERE user_id=?',(user_id,)); db.commit()
