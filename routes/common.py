"""Helpers shared by every route module."""
from datetime import datetime, timezone

from flask import g, jsonify

import logs
from store import db

log = logs.get('web')


def now():
    return datetime.now(timezone.utc).isoformat()


def err(msg, code=400):
    return jsonify({'success': False, 'error': msg}), code


def ok(**kw):
    return jsonify({'success': True, **kw})


def audit(action, detail='', host_id=None, decision='auto', user=None):
    """Record a web-layer mutation in the audit log as the calling user."""
    u = user or g.user
    db.execute('INSERT INTO audit(ts, user_id, username, host_id, action, detail, decision)'
               ' VALUES(?,?,?,?,?,?,?)',
               (now(), u['id'], u['username'], host_id, action, detail, decision))
