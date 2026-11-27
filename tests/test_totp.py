"""Two-factor login (TOTP)."""
import base64
import time

import pytest

import auth
from store import db

RFC_SECRET = base64.b32encode(b'12345678901234567890').decode()


@pytest.mark.parametrize('t,expected', [
    (59, '94287082'), (1111111109, '07081804'), (1234567890, '89005924'), (2000000000, '69279037')])
def test_rfc6238_vectors(t, expected):
    assert auth.totp_code(RFC_SECRET, t // 30) == expected[-6:]


def test_code_is_accepted_one_step_either_side_but_not_two():
    now = 1_700_000_000
    step = now // 30
    for drift in (-1, 0, 1):
        assert auth.totp_match(RFC_SECRET, auth.totp_code(RFC_SECRET, step + drift), now=now) == step + drift
    assert auth.totp_match(RFC_SECRET, auth.totp_code(RFC_SECRET, step + 2), now=now) is None
    assert auth.totp_match(RFC_SECRET, auth.totp_code(RFC_SECRET, step - 2), now=now) is None


def test_a_used_code_cannot_be_replayed():
    now = 1_700_000_000
    step = now // 30
    code = auth.totp_code(RFC_SECRET, step)
    assert auth.totp_match(RFC_SECRET, code, last_counter=0, now=now) == step
    assert auth.totp_match(RFC_SECRET, code, last_counter=step, now=now) is None


def test_garbage_codes_are_rejected():
    for bad in ('', None, 'abcdef', '12345', '1234567', '000000 000000'):
        assert auth.totp_match(RFC_SECRET, bad) is None


def _enrol(client, login, make_user, name):
    rec, pw = make_user(name, role='operator')
    tok = login(rec['username'], pw)
    h = {'X-CSRF-Token': tok}
    r = client.post('/api/2fa/setup', json={'password': pw}, headers=h).get_json()
    secret = r['secret']
    assert r['uri'].startswith('otpauth://totp/') and secret in r['uri']
    code = auth.totp_code(secret, int(time.time() // 30))
    codes = client.post('/api/2fa/enable', json={'code': code}, headers=h).get_json()['recovery_codes']
    client.post('/api/logout', headers=h)
    return rec, pw, secret, codes


def _fresh_code(secret, uid):
    """A code newer than the last accepted step (the replay guard is real)."""
    last = db.query_one('SELECT totp_last_counter AS c FROM users WHERE id=?', (uid,))['c']
    return auth.totp_code(secret, max(int(time.time() // 30), last) + 1)


def test_setup_needs_the_password_and_a_working_code(client, login, make_user):
    rec, pw = make_user('totp-setup', role='operator')
    h = {'X-CSRF-Token': login(rec['username'], pw)}
    assert client.post('/api/2fa/setup', json={'password': 'wrong'}, headers=h).status_code == 400
    secret = client.post('/api/2fa/setup', json={'password': pw}, headers=h).get_json()['secret']
    assert client.post('/api/2fa/enable', json={'code': '000000'}, headers=h).status_code == 400
    assert not client.get('/api/2fa').get_json()['enabled'], 'a bad code must not enable it'
    stored = db.query_one('SELECT totp_secret_enc AS s FROM users WHERE id=?', (rec['id'],))['s']
    assert secret not in stored, 'the secret must be encrypted at rest'


def test_login_requires_the_second_factor_once_enabled(client, login, make_user):
    from routes import account
    account._LOGIN_FAILS.clear()
    rec, pw, secret, _ = _enrol(client, login, make_user, 'totp-login')
    r = client.post('/api/login', json={'username': rec['username'], 'password': pw})
    assert r.status_code == 401 and r.get_json()['need_2fa'] is True
    assert client.get('/api/me').status_code == 401, 'password alone must not create a session'
    r = client.post('/api/login', json={'username': rec['username'], 'password': pw, 'code': '123456'})
    assert r.status_code == 401
    r = client.post('/api/login', json={'username': rec['username'], 'password': pw,
                                        'code': _fresh_code(secret, rec['id'])})
    assert r.status_code == 200 and r.get_json()['user']['totp_enabled'] is True
    account._LOGIN_FAILS.clear()


def test_wrong_password_never_reveals_that_2fa_is_on(client, login, make_user):
    from routes import account
    account._LOGIN_FAILS.clear()
    rec, _, _, _ = _enrol(client, login, make_user, 'totp-oracle')
    r = client.post('/api/login', json={'username': rec['username'], 'password': 'nope'})
    assert r.status_code == 401 and 'need_2fa' not in r.get_json()
    account._LOGIN_FAILS.clear()


def test_recovery_code_works_exactly_once(client, login, make_user):
    from routes import account
    account._LOGIN_FAILS.clear()
    rec, pw, _, codes = _enrol(client, login, make_user, 'totp-recovery')
    assert len(codes) == auth.RECOVERY_CODES
    stored = db.query_one('SELECT recovery_json AS r FROM users WHERE id=?', (rec['id'],))['r']
    assert codes[0] not in stored, 'recovery codes are stored hashed'
    body = {'username': rec['username'], 'password': pw, 'code': codes[0].upper()}
    assert client.post('/api/login', json=body).status_code == 200
    client.post('/api/logout', headers={'X-CSRF-Token': client.get('/api/me').get_json()['csrf']})
    assert client.post('/api/login', json=body).status_code == 401
    assert auth.recovery_left(auth.get_user(rec['id'])) == auth.RECOVERY_CODES - 1
    account._LOGIN_FAILS.clear()


def test_code_guessing_locks_the_account_step(client, login, make_user, monkeypatch):
    from routes import account
    rec, pw, secret, _ = _enrol(client, login, make_user, 'totp-lock')
    monkeypatch.setattr(account, 'LOGIN_MAX_FAILS', 10_000)     # isolate the per-account limit
    account._LOGIN_FAILS.clear()
    account._TOTP_FAILS.clear()
    for _ in range(account.TOTP_MAX_FAILS):
        client.post('/api/login', json={'username': rec['username'], 'password': pw, 'code': '000000'})
    r = client.post('/api/login', json={'username': rec['username'], 'password': pw,
                                        'code': _fresh_code(secret, rec['id'])})
    assert r.status_code == 429, 'a correct code during the lock must still be refused'
    account._TOTP_FAILS.clear()
    account._LOGIN_FAILS.clear()


def test_disable_needs_password_and_code_and_admin_can_reset(client, login, make_user):
    from routes import account
    account._LOGIN_FAILS.clear()
    rec, pw, secret, _ = _enrol(client, login, make_user, 'totp-off')
    r = client.post('/api/login', json={'username': rec['username'], 'password': pw,
                                        'code': _fresh_code(secret, rec['id'])})
    h = {'X-CSRF-Token': r.get_json()['csrf']}
    assert client.post('/api/2fa/disable', json={'password': pw, 'code': '000000'}, headers=h).status_code == 400
    assert client.post('/api/2fa/disable', json={'password': 'x', 'code': '1'}, headers=h).status_code == 400
    assert client.delete(f"/api/users/{rec['id']}/2fa", headers=h).status_code == 403   # not an admin
    client.post('/api/logout', headers=h)
    h = {'X-CSRF-Token': login('admin', 'testpass123')}
    assert client.delete(f"/api/users/{rec['id']}/2fa", headers=h).status_code == 200
    after = auth.get_user(rec['id'])
    assert not after['totp_enabled'] and not after['totp_secret_enc'] and after['recovery_json'] == '[]'
