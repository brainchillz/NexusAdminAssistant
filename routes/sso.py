"""Single sign-on: the callback that turns an issuer assertion into a session,
and the admin enrollment endpoints. Verification itself lives in sso.py."""
import secrets as _secrets
import time

from flask import Blueprint, g, redirect, request, session

import auth
import sso
from routes import account
from routes.common import audit, err, log, ok

bp = Blueprint('sso', __name__)

# How long a verified assertion may wait for the account's two-factor code.
PENDING_TTL = 300
_LOCKED_MSG = "Single sign-on is fixed by this install's environment and cannot be changed here"


def pending():
    """The half-finished SSO sign-in in this browser session, or None."""
    p = session.get('sso_2fa')
    if not isinstance(p, dict) or p.get('exp', 0) < time.time():
        session.pop('sso_2fa', None)
        return None
    return p


def _start(rec):
    auth.login_session(rec)            # clears the session first
    session['csrf'] = _secrets.token_urlsafe(32)


@bp.route('/sso/callback')
def sso_callback():
    """Exchange a signed assertion for an ordinary local session.

    The ONLY place an assertion is accepted. Registered unconditionally so an
    enrollment made in Settings applies without a restart; unconfigured, 404.
    """
    if not sso.enabled():
        return err('not found', 404)
    sub = sso.verify(request.args.get('a'))
    dest = sso.safe_next(request.args.get('next'))
    if not sub:
        log.warning('sso: rejected assertion from=%s', request.remote_addr)
        return redirect('/?sso_error=invalid', code=302)
    rec = auth.get_user_by_name(sub)
    if not rec:
        log.warning('sso: subject %r has no account here from=%s', sub, request.remote_addr)
        return redirect('/?sso_error=unknown_user', code=302)
    if rec.get('totp_enabled'):
        # The issuer stood in for the password; the second factor is still owed.
        session.clear()
        session['sso_2fa'] = {'uid': rec['id'], 'exp': int(time.time()) + PENDING_TTL, 'next': dest}
        return redirect('/?sso=2fa', code=302)
    _start(rec)
    log.info('login ok (sso) user=%s from=%s', rec['username'], request.remote_addr)
    return redirect(dest, code=302)


@bp.route('/api/sso/2fa', methods=['POST'])
def api_sso_2fa():
    """Finish an SSO sign-in for an account with two-factor turned on."""
    p = pending()
    if not p:
        return err('that sign-in expired — start again', 401)
    rec = auth.get_user(p['uid'])
    if not rec or not rec.get('totp_enabled'):
        session.pop('sso_2fa', None)
        return err('that sign-in expired — start again', 401)
    if account._totp_locked(rec['id']):
        return err('too many wrong codes — wait 15 minutes', 429)
    d = request.get_json(force=True, silent=True) or {}
    how = auth.check_second_factor(rec, str(d.get('code') or '').strip())
    if not how:
        account._totp_fail(rec['id'])
        log.warning('sso: wrong second factor user=%s from=%s', rec['username'], request.remote_addr)
        return err('that code is not valid', 401)
    account._TOTP_FAILS.pop(rec['id'], None)
    if how == 'recovery':
        log.warning('login user=%s used a recovery code (%d left)', rec['username'],
                    auth.recovery_left(auth.get_user(rec['id'])))
    dest = sso.safe_next(p.get('next'))
    _start(rec)
    log.info('login ok (sso+2fa) user=%s from=%s', rec['username'], request.remote_addr)
    return ok(user=auth.public_user(rec), csrf=session['csrf'], next=dest)


# ─── enrollment (admin) ───────────────────────────────────────────────
@bp.route('/api/sso')
@auth.require_admin
def api_sso_status():
    cfg = sso.config() or {}
    return ok(configured=sso.enabled(), locked=sso.locked(), source=cfg.get('source'),
              issuer=cfg.get('issuer', ''), audience=cfg.get('audience', ''),
              kid=cfg.get('kid', ''),
              callback=request.host_url.rstrip('/') + '/sso/callback')


@bp.route('/api/sso/enroll', methods=['POST'])
@auth.require_admin
def api_sso_enroll():
    """Redeem a one-time enrollment code. Admin here AND a code minted by an
    admin at the issuer — neither side can enroll the other alone."""
    if sso.locked():
        return err(_LOCKED_MSG, 409)
    d = request.get_json(force=True, silent=True) or {}
    issuer = str(d.get('issuer') or '').strip().rstrip('/')
    code = str(d.get('code') or '').strip()
    insecure = bool(d.get('insecure'))
    if not issuer.startswith('https://'):
        return err('the issuer must be an https:// URL')
    if not code:
        return err('the enrollment code is required')
    result, e = sso.redeem(issuer, code, request.host_url.rstrip('/') + '/sso/callback',
                           verify_tls=not insecure)
    if e:
        return err(e)
    sso.save_stored(result['issuer'], result['key'], result.get('kid', ''), result['audience'])
    audit('sso:enroll', f"{result['issuer']} as {result['audience']}"
          + (' (certificate check skipped)' if insecure else ''))
    log.warning('sso enrolled issuer=%s audience=%s by %s', result['issuer'],
                result['audience'], g.user['username'])
    return ok(issuer=result['issuer'], audience=result['audience'], kid=result.get('kid', ''))


@bp.route('/api/sso', methods=['DELETE'])
@auth.require_admin
def api_sso_disable():
    """Remove a UI-made enrollment. Asks for the password: detaching the way
    people sign in should not be one click from a borrowed browser."""
    if sso.locked():
        return err(_LOCKED_MSG, 409)
    d = request.get_json(force=True, silent=True) or {}
    if not auth.authenticate(g.user['username'], d.get('password', '')):
        return err('current password is wrong', 403)
    sso.clear_stored()
    audit('sso:disable')
    log.warning('sso enrollment removed by %s', g.user['username'])
    return ok()
