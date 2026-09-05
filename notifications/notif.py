from flask import Blueprint, session, jsonify
from database.db import get_notifications, get_unread_count

notif_bp = Blueprint('notif', __name__)


@notif_bp.route('/notifications/poll')
def poll_notifications():
    if 'user_id' not in session:
        return jsonify({'ok': False, 'notifications': [], 'unread_count': 0}), 401
    rows = get_notifications(session['user_id'], 10)
    return jsonify({
        'ok': True,
        'unread_count': get_unread_count(session['user_id']),
        'notifications': [dict(row) for row in rows],
    })
