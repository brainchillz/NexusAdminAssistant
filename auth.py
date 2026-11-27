"""Authentication, roles, and tag-scoping.

Roles: admin (all + user/host/LLM management), operator (use the agent on hosts
in scope, no admin), viewer (read-only). Tag scope: a user with non-empty
scope_tags sees/acts only on hosts bearing any of those tags; admins are always
unscoped. Enforcement lives here + in inventory.py (out-of-scope host = 404).
"""
import base64
import functools
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
from datetime import datetime, timezone
from urllib.parse import quote

from flask import g, jsonify, session
from werkzeug.security import check_password_hash, generate_password_hash

from store import crypto, db

ROLES = ('admin', 'operator', 'viewer')

# Compared against when a username is unknown, so a missing user costs the same
# time as a wrong password — no login-timing oracle to enumerate usernames.
_DUMMY_HASH = generate_password_hash('naa-dummy-password')


def _now():
    return datetime.now(timezone.utc).isoformat()


def _uid():
    return secrets.token_hex(8)


# ─── bootstrap ────────────────────────────────────────────────────────
def ensure_admin():
    """First-run: create an admin if no users exist. Password from
    NAA_ADMIN_PASSWORD or random (printed once to stderr)."""
    if db.query_one('SELECT id FROM users LIMIT 1'):
        return
    pw = os.environ.get('NAA_ADMIN_PASSWORD') or secrets.token_urlsafe(12)
    db.execute(
        'INSERT INTO users(id, username, pw_hash, role, scope_tags, must_change, created_at)'
        ' VALUES(?,?,?,?,?,?,?)',
        (_uid(), 'admin', generate_password_hash(pw), 'admin', '[]', 1, _now()),
    )
    if not os.environ.get('NAA_ADMIN_PASSWORD'):
        print(f'\n*** First-run admin created: admin / {pw}  (change on first login) ***\n',
              file=sys.stderr)


# ─── login / session ──────────────────────────────────────────────────
def authenticate(username, password):
    rec = db.query_one('SELECT * FROM users WHERE username=?', (username,))
    if not rec:
        check_password_hash(_DUMMY_HASH, password or '')  # equalize timing
        return None
    if not check_password_hash(rec['pw_hash'], password or ''):
        return None
    return rec


def login_session(rec):
    session.clear()
    session['uid'] = rec['id']
    session['username'] = rec['username']
    session['role'] = rec['role']
    session.permanent = True


def current_user():
    uid = session.get('uid')
    if not uid:
        return None
    return db.query_one('SELECT * FROM users WHERE id=?', (uid,))


def get_user(uid):
    return db.query_one('SELECT * FROM users WHERE id=?', (uid,))


def get_user_by_name(username):
    return db.query_one('SELECT * FROM users WHERE username=?', (username,))


def scope_tags(rec):
    """Return the user's tag scope as a list, or None if unscoped (admins/empty)."""
    if not rec or rec['role'] == 'admin':
        return None
    tags = json.loads(rec.get('scope_tags') or '[]')
    return tags or None


def scope_allows(rec, host_tags):
    scope = scope_tags(rec)
    if scope is None:
        return True
    return bool(set(scope) & set(host_tags or []))


# ─── two-factor (TOTP, RFC 6238) ──────────────────────────────────────
# Standard-library only: HMAC-SHA1, 30-second steps, 6 digits — what every
# authenticator app speaks. The secret is Fernet-encrypted at rest like every
# other credential here; recovery codes are stored as hashes.
TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_ISSUER = 'Nexus Admin Assistant'
RECOVERY_CODES = 8


def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_code(secret, counter):
    """The code for one time step (pure — the RFC 6238 test vectors pin this)."""
    key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    num = struct.unpack('>I', digest[off:off + 4])[0] & 0x7FFFFFFF
    return str(num % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


def totp_match(secret, code, last_counter=0, now=None, window=1):
    """Return the time step `code` is valid for, or None.

    Accepts one step either side for clock drift. A step at or before
    `last_counter` is refused, so a code seen over someone's shoulder (or
    captured in transit) cannot be used a second time.
    """
    code = ''.join(ch for ch in str(code or '') if ch.isdigit())
    if len(code) != TOTP_DIGITS:
        return None
    current = int((time.time() if now is None else now) // TOTP_STEP)
    for counter in range(current - window, current + window + 1):
        if counter > last_counter and hmac.compare_digest(totp_code(secret, counter), code):
            return counter
    return None


def totp_uri(username, secret):
    label = quote(f'{TOTP_ISSUER}:{username}')
    return (f'otpauth://totp/{label}?secret={secret}&issuer={quote(TOTP_ISSUER)}'
            f'&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}')


def _hash_recovery(code):
    return hashlib.sha256(code.replace('-', '').strip().lower().encode()).hexdigest()


def totp_begin(uid):
    """Start enrolment: store a fresh secret, NOT yet enabled, and return it."""
    secret = totp_new_secret()
    db.execute('UPDATE users SET totp_secret_enc=?, totp_enabled=0, totp_last_counter=0 WHERE id=?',
               (crypto.encrypt(secret), uid))
    return secret


def totp_enable(uid, code):
    """Finish enrolment by proving the authenticator works. Returns the one-time
    recovery codes (shown once, stored only as hashes), or None on a bad code."""
    rec = db.query_one('SELECT * FROM users WHERE id=?', (uid,))
    secret = crypto.decrypt((rec or {}).get('totp_secret_enc', ''))
    if not secret:
        return None
    counter = totp_match(secret, code)
    if counter is None:
        return None
    codes = [f'{secrets.token_hex(3)}-{secrets.token_hex(3)}' for _ in range(RECOVERY_CODES)]
    db.execute('UPDATE users SET totp_enabled=1, totp_last_counter=?, recovery_json=? WHERE id=?',
               (counter, json.dumps([_hash_recovery(c) for c in codes]), uid))
    return codes


def totp_disable(uid):
    db.execute("UPDATE users SET totp_enabled=0, totp_secret_enc='', totp_last_counter=0,"
               " recovery_json='[]' WHERE id=?", (uid,))


def recovery_left(rec):
    return len(json.loads(rec.get('recovery_json') or '[]'))


def check_second_factor(rec, code):
    """Verify a login's second factor: a TOTP code, or a recovery code (which is
    consumed). Returns 'totp', 'recovery', or None."""
    secret = crypto.decrypt(rec.get('totp_secret_enc', ''))
    if not secret:
        return None
    counter = totp_match(secret, code, last_counter=rec.get('totp_last_counter') or 0)
    if counter is not None:
        db.execute('UPDATE users SET totp_last_counter=? WHERE id=?', (counter, rec['id']))
        return 'totp'
    hashes = json.loads(rec.get('recovery_json') or '[]')
    h = _hash_recovery(str(code or ''))
    for stored in hashes:
        if hmac.compare_digest(stored, h):
            hashes.remove(stored)
            db.execute('UPDATE users SET recovery_json=? WHERE id=?', (json.dumps(hashes), rec['id']))
            return 'recovery'
    return None


# ─── guards ───────────────────────────────────────────────────────────
def require_login(fn):
    @functools.wraps(fn)
    def wrap(*a, **k):
        rec = current_user()
        if not rec:
            return jsonify({'success': False, 'error': 'auth required'}), 401
        g.user = rec
        return fn(*a, **k)
    return wrap


def require_role(*roles):
    def deco(fn):
        @functools.wraps(fn)
        def wrap(*a, **k):
            rec = current_user()
            if not rec:
                return jsonify({'success': False, 'error': 'auth required'}), 401
            if rec['role'] not in roles:
                return jsonify({'success': False, 'error': 'forbidden'}), 403
            g.user = rec
            return fn(*a, **k)
        return wrap
    return deco


require_admin = require_role('admin')
# operators and admins may write; viewers are read-only
require_operator = require_role('admin', 'operator')


# ─── user CRUD (admin) ────────────────────────────────────────────────
def public_user(rec):
    return {
        'id': rec['id'], 'username': rec['username'], 'role': rec['role'],
        'scope_tags': json.loads(rec.get('scope_tags') or '[]'),
        'must_change': bool(rec['must_change']),
        'totp_enabled': bool(rec.get('totp_enabled')),
    }


def list_users():
    return [public_user(r) for r in db.query('SELECT * FROM users ORDER BY username')]


def create_user(username, password, role='operator', tags=None):
    if role not in ROLES:
        raise ValueError('bad role')
    if db.query_one('SELECT id FROM users WHERE username=?', (username,)):
        raise ValueError('username exists')
    uid = _uid()
    db.execute(
        'INSERT INTO users(id, username, pw_hash, role, scope_tags, must_change, created_at)'
        ' VALUES(?,?,?,?,?,?,?)',
        (uid, username, generate_password_hash(password), role,
         json.dumps(tags or []), 1, _now()),
    )
    return uid


def set_password(uid, password, must_change=False):
    db.execute('UPDATE users SET pw_hash=?, must_change=? WHERE id=?',
               (generate_password_hash(password), 1 if must_change else 0, uid))


def update_user(uid, role=None, tags=None):
    if role is not None:
        if role not in ROLES:
            raise ValueError('bad role')
        db.execute('UPDATE users SET role=? WHERE id=?', (role, uid))
    if tags is not None:
        db.execute('UPDATE users SET scope_tags=? WHERE id=?', (json.dumps(tags), uid))


def delete_user(uid):
    rec = db.query_one('SELECT * FROM users WHERE id=?', (uid,))
    if not rec:
        return
    if rec['role'] == 'admin':
        admins = db.query('SELECT id FROM users WHERE role="admin"')
        if len(admins) <= 1:
            raise ValueError('cannot delete the last admin')
    db.execute('DELETE FROM users WHERE id=?', (uid,))
