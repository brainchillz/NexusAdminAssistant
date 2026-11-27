"""Login/session, password change, and user management."""
import secrets as _secrets
import time

from flask import Blueprint, g, jsonify, request, session

import auth
import sso
from routes.common import audit, err, log, ok

bp = Blueprint('account', __name__)


# ─── auth ─────────────────────────────────────────────────────────────
# Brute-force damping: failures were neither rate-limited nor recorded, so an
# attempt run was both unimpeded and invisible.
_LOGIN_FAILS = {}          # remote_addr -> [count, first_ts]
LOGIN_MAX_FAILS = 8
LOGIN_WINDOW = 60


def _login_fail(addr, username):
    ent = _LOGIN_FAILS.get(addr)
    now = time.time()
    if not ent or now - ent[1] > LOGIN_WINDOW:
        ent = [0, now]
    ent[0] += 1
    _LOGIN_FAILS[addr] = ent
    log.warning('login failed user=%r from=%s (%d in window)', username, addr, ent[0])


def _login_blocked(addr):
    ent = _LOGIN_FAILS.get(addr)
    if not ent:
        return False
    if time.time() - ent[1] > LOGIN_WINDOW:
        _LOGIN_FAILS.pop(addr, None)
        return False
    return ent[0] >= LOGIN_MAX_FAILS


@bp.route('/api/login', methods=['POST'])
def api_login():
    d = request.get_json(force=True, silent=True) or {}
    if _login_blocked(request.remote_addr):
        return err('too many failed attempts — wait a minute and try again', 429)
    rec = auth.authenticate(d.get('username', ''), d.get('password', ''))
    if not rec:
        _login_fail(request.remote_addr, d.get('username', ''))
        return err('invalid credentials', 401)
    if rec.get('totp_enabled'):
        code = str(d.get('code') or '').strip()
        if not code:
            # not a failure: the client asks for the code as a second step
            return jsonify({'success': False, 'need_2fa': True,
                            'error': 'enter the code from your authenticator app'}), 401
        if _totp_locked(rec['id']):
            return jsonify({'success': False, 'need_2fa': True,
                            'error': 'too many wrong codes — wait 15 minutes'}), 429
        how = auth.check_second_factor(rec, code)
        if not how:
            _totp_fail(rec['id'])
            _login_fail(request.remote_addr, rec['username'])
            return jsonify({'success': False, 'need_2fa': True,
                            'error': 'that code is not valid'}), 401
        _TOTP_FAILS.pop(rec['id'], None)
        if how == 'recovery':
            log.warning('login user=%s used a recovery code (%d left)', rec['username'],
                        auth.recovery_left(auth.get_user(rec['id'])))
    log.info('login ok user=%s from=%s', rec['username'], request.remote_addr)
    auth.login_session(rec)
    session['csrf'] = _secrets.token_urlsafe(32)
    _LOGIN_FAILS.pop(request.remote_addr, None)
    return ok(user=auth.public_user(rec), csrf=session['csrf'])


# A second, per-account limit for the code step: the per-address limit above
# resets when the attacker changes address, and six digits is a small space.
_TOTP_FAILS = {}           # user id -> [count, first_ts]
TOTP_MAX_FAILS = 10
TOTP_LOCK = 900


def _totp_fail(uid):
    ent = _TOTP_FAILS.get(uid)
    now = time.time()
    if not ent or now - ent[1] > TOTP_LOCK:
        ent = [0, now]
    ent[0] += 1
    _TOTP_FAILS[uid] = ent


def _totp_locked(uid):
    ent = _TOTP_FAILS.get(uid)
    if not ent:
        return False
    if time.time() - ent[1] > TOTP_LOCK:
        _TOTP_FAILS.pop(uid, None)
        return False
    return ent[0] >= TOTP_MAX_FAILS


@bp.route('/api/logout', methods=['POST'])
def api_logout():
    session.clear()
    return ok()


@bp.route('/api/me')
def api_me():
    rec = auth.current_user()
    if not rec:
        # The login screen has to know whether to offer single sign-on before
        # anyone is signed in, so the (public) hint rides on the 401.
        body = {'success': False, 'error': 'auth required'}
        if sso.enabled():
            from routes.sso import pending
            body['sso'] = sso.login_hint()
            body['sso_2fa'] = bool(pending())
        return jsonify(body), 401
    if not session.get('csrf'):        # session predates CSRF (or was restored)
        session['csrf'] = _secrets.token_urlsafe(32)
    return ok(user=auth.public_user(rec), csrf=session['csrf'])


@bp.route('/api/change-password', methods=['POST'])
@auth.require_login
def api_change_password():
    d = request.get_json(force=True, silent=True) or {}
    new = d.get('new_password', '')
    if len(new) < 6:
        return err('password too short (min 6)')
    if not auth.authenticate(g.user['username'], d.get('old_password', '')):
        return err('current password is wrong')
    auth.set_password(g.user['id'], new, must_change=False)
    return ok()


# ─── two-factor enrolment ─────────────────────────────────────────────
@bp.route('/api/2fa')
@auth.require_login
def api_2fa_status():
    return ok(enabled=bool(g.user.get('totp_enabled')), recovery_left=auth.recovery_left(g.user))


@bp.route('/api/2fa/setup', methods=['POST'])
@auth.require_login
def api_2fa_setup():
    """Step 1: issue a secret. Asks for the password again so a borrowed,
    already-logged-in browser can't bind the account to someone else's phone."""
    d = request.get_json(force=True, silent=True) or {}
    if not auth.authenticate(g.user['username'], d.get('password', '')):
        return err('current password is wrong')
    if g.user.get('totp_enabled'):
        return err('two-factor is already on — turn it off first to re-enrol')
    secret = auth.totp_begin(g.user['id'])
    return ok(secret=secret, uri=auth.totp_uri(g.user['username'], secret))


@bp.route('/api/2fa/enable', methods=['POST'])
@auth.require_login
def api_2fa_enable():
    """Step 2: prove the authenticator works; returns the recovery codes once."""
    d = request.get_json(force=True, silent=True) or {}
    codes = auth.totp_enable(g.user['id'], d.get('code', ''))
    if not codes:
        return err('that code is not valid — check the time on your phone and try the next code')
    audit('2fa:enable', g.user['username'])
    log.info('2fa enabled user=%s', g.user['username'])
    return ok(recovery_codes=codes)


@bp.route('/api/2fa/disable', methods=['POST'])
@auth.require_login
def api_2fa_disable():
    d = request.get_json(force=True, silent=True) or {}
    if not auth.authenticate(g.user['username'], d.get('password', '')):
        return err('current password is wrong')
    if g.user.get('totp_enabled') and not auth.check_second_factor(g.user, d.get('code', '')):
        return err('that code is not valid')
    auth.totp_disable(g.user['id'])
    audit('2fa:disable', g.user['username'])
    log.info('2fa disabled user=%s', g.user['username'])
    return ok()


@bp.route('/api/users/<uid>/2fa', methods=['DELETE'])
@auth.require_admin
def api_users_2fa_reset(uid):
    """Admin recovery for a user who lost their phone AND their recovery codes."""
    rec = auth.get_user(uid)
    if not rec:
        return err('not found', 404)
    auth.totp_disable(uid)
    _TOTP_FAILS.pop(uid, None)
    audit('2fa:reset', rec['username'])
    log.warning('2fa reset for user=%s by %s', rec['username'], g.user['username'])
    return ok()


# ─── users (admin) ────────────────────────────────────────────────────
@bp.route('/api/users')
@auth.require_admin
def api_users():
    return ok(users=auth.list_users())


@bp.route('/api/users', methods=['POST'])
@auth.require_admin
def api_users_create():
    d = request.get_json(force=True, silent=True) or {}
    try:
        auth.create_user(d['username'], d.get('password') or _secrets.token_urlsafe(10),
                         d.get('role', 'operator'), d.get('tags', []))
    except (KeyError, ValueError) as e:
        return err(str(e))
    return ok()


@bp.route('/api/users/<uid>', methods=['PUT'])
@auth.require_admin
def api_users_update(uid):
    d = request.get_json(force=True, silent=True) or {}
    try:
        if 'password' in d and d['password']:
            auth.set_password(uid, d['password'], must_change=True)
        auth.update_user(uid, role=d.get('role'), tags=d.get('tags'))
    except ValueError as e:
        return err(str(e))
    return ok()


@bp.route('/api/users/<uid>', methods=['DELETE'])
@auth.require_admin
def api_users_delete(uid):
    if uid == g.user['id']:
        return err('cannot delete yourself')
    try:
        auth.delete_user(uid)
    except ValueError as e:
        return err(str(e))
    return ok()
