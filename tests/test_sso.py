"""Single sign-on: the verifier, the callback route, and enrollment.

The assertions are REAL issuer output (tests/fixtures/sso_assertions.json,
minted by the issuer's own fixture tool). This app cannot mint — it holds no
signing code — so tokens built here would only prove the verifier agrees with
itself.
"""
import base64
import json
import time
from pathlib import Path

import pytest

import auth
import sso
from routes import account
from store import settings

FX = json.loads((Path(__file__).parent / 'fixtures' / 'sso_assertions.json').read_text())
NOW = FX['now']
# what a browser sends when the issuer redirects it back: a cross-site navigation
NAV = {'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document'}


def tok(name):
    return FX['assertions'][name]


@pytest.fixture
def enrolled(monkeypatch):
    """Enrolled the way the Settings page does it (stored, not env), with the
    clock pinned inside the fixture assertions' lifetime."""
    settings.set_sso({'issuer': FX['issuer'], 'pubkey': FX['pubkey'],
                      'kid': FX['kid'], 'audience': FX['audience']})
    monkeypatch.setattr(sso, '_seen', {})
    monkeypatch.setattr(sso.time, 'time', lambda: NOW)
    yield sso
    settings.set_sso({})


@pytest.fixture
def no_sso():
    settings.set_sso({})


# ─── off by default ───────────────────────────────────────────────────
def test_off_out_of_the_box(client, no_sso):
    assert sso.enabled() is False
    assert sso.verify(tok('valid'), now=NOW) is None
    assert client.get('/sso/callback?a=' + tok('valid')).status_code == 404
    me = client.get('/api/me')
    assert me.status_code == 401 and 'sso' not in me.get_json()


def test_half_configured_is_off(no_sso):
    for bad in ('', 'not-a-key', FX['pubkey'][:20]):
        settings.set_sso({'issuer': FX['issuer'], 'pubkey': bad, 'audience': 'x'})
        assert sso.enabled() is False
    settings.set_sso({})


def test_environment_wins_and_locks(enrolled, monkeypatch):
    monkeypatch.setattr(sso, 'SSO_ISSUER', 'https://other.example')
    monkeypatch.setattr(sso, 'SSO_PUBKEY', FX['pubkey'])
    assert sso.locked() and sso.config()['issuer'] == 'https://other.example'
    assert sso.verify(tok('valid'), now=NOW) is None      # stored issuer no longer trusted


# ─── the verifier, against real issuer output ─────────────────────────
def test_valid_assertion_yields_subject(enrolled):
    assert sso.verify(tok('valid'), now=NOW) == 'admin'


def test_assertion_is_single_use(enrolled):
    assert sso.verify(tok('valid'), now=NOW) == 'admin'
    assert sso.verify(tok('valid'), now=NOW) is None


@pytest.mark.parametrize('name', ['expired', 'wrong_audience', 'wrong_issuer',
                                  'issued_in_the_future', 'signed_by_another_key'])
def test_bad_assertions_are_rejected(enrolled, name):
    assert sso.verify(tok(name), now=NOW) is None


def test_expiry_boundary(enrolled):
    assert sso.verify(tok('valid'), now=NOW + 120) is None


def _b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b'=').decode()


def test_tampering_and_alg_confusion(enrolled):
    h, p, s = tok('valid').split('.')
    payload = json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))
    forged = _b64({**payload, 'sub': 'root'})
    assert sso.verify(f'{h}.{forged}.{s}', now=NOW) is None             # payload swapped
    assert sso.verify(f'{_b64({"alg": "none", "typ": "nxa"})}.{p}.', now=NOW) is None
    assert sso.verify(f'{_b64({"alg": "HS256", "typ": "nxa"})}.{p}.{s}', now=NOW) is None
    assert sso.verify(f'{_b64({"alg": "EdDSA", "typ": "JWT"})}.{p}.{s}', now=NOW) is None
    for junk in (None, '', 'a.b', 'a.b.c', 'a.b.c.d', 12, '..'):
        assert sso.verify(junk, now=NOW) is None
    assert sso.verify(tok('valid'), now=NOW) == 'admin'   # none of that spent the real one


def test_wrong_kid_is_rejected(enrolled):
    settings.set_sso({**settings.get_sso(), 'kid': 'ffffffffffffffff'})
    assert sso.verify(tok('valid'), now=NOW) is None


@pytest.mark.parametrize('value,want', [
    ('/', '/'), ('/?c=abc', '/?c=abc'), (None, '/'), ('', '/'),
    ('https://evil.example/', '/'), ('//evil.example', '/'), ('/\\evil.example', '/'),
    ('\\\\evil.example', '/'), ('/a\nb', '/'), ('x', '/'), ('/' + 'a' * 600, '/'),
])
def test_next_is_reduced_to_a_same_site_path(value, want):
    assert sso.safe_next(value) == want


# ─── the callback, as the browser delivers it ─────────────────────────
def test_callback_becomes_an_ordinary_session(client, enrolled):
    me = client.get('/api/me')
    assert me.status_code == 401
    assert me.get_json()['sso'] == {'issuer': FX['issuer'], 'audience': FX['audience']}
    r = client.get('/sso/callback?a=' + tok('valid') + '&next=/%3Fc%3D1', headers=NAV)
    assert r.status_code == 302 and r.headers['Location'] == '/?c=1'
    me = client.get('/api/me').get_json()
    assert me['success'] and me['user']['username'] == 'admin' and me['user']['role'] == 'admin'
    # an ordinary session: CSRF applies exactly as after a password login
    assert client.post('/api/admin/drain', json={'on': False}).status_code == 403
    assert client.post('/api/admin/drain', json={'on': False},
                       headers={'X-CSRF-Token': me['csrf']}).status_code == 200


def test_callback_cannot_be_replayed(client, enrolled):
    assert client.get('/sso/callback?a=' + tok('valid')).headers['Location'] == '/'
    csrf = client.get('/api/me').get_json()['csrf']
    assert client.post('/api/logout', headers={'X-CSRF-Token': csrf}).status_code == 200
    r = client.get('/sso/callback?a=' + tok('valid'))
    assert r.headers['Location'] == '/?sso_error=invalid'
    assert client.get('/api/me').status_code == 401


def test_callback_never_creates_an_account(client, enrolled):
    r = client.get('/sso/callback?a=' + tok('unknown_user'))
    assert r.headers['Location'] == '/?sso_error=unknown_user'
    assert client.get('/api/me').status_code == 401
    assert auth.get_user_by_name('nosuchuser') is None


@pytest.mark.parametrize('name', ['expired', 'wrong_audience', 'wrong_issuer', 'signed_by_another_key'])
def test_callback_rejects_bad_assertions(client, enrolled, name):
    r = client.get('/sso/callback?a=' + tok(name))
    assert r.status_code == 302 and r.headers['Location'] == '/?sso_error=invalid'
    assert client.get('/api/me').status_code == 401


def test_callback_never_redirects_off_site(client, enrolled):
    r = client.get('/sso/callback?a=' + tok('valid') + '&next=https://evil.example/')
    assert r.headers['Location'] == '/'


def test_assertion_is_not_a_bearer_credential(client, enrolled):
    r = client.get('/api/hosts', headers={'Authorization': 'Bearer ' + tok('valid')})
    assert r.status_code == 401


# ─── two-factor still applies ─────────────────────────────────────────
@pytest.fixture
def admin_with_2fa(monkeypatch):
    rec = auth.get_user_by_name('admin')
    secret = auth.totp_begin(rec['id'])
    real = time.time()                      # TOTP works on the real clock
    monkeypatch.setattr(auth.time, 'time', lambda: real)
    assert auth.totp_enable(rec['id'], auth.totp_code(secret, int(real // 30)))
    monkeypatch.setattr(account, '_TOTP_FAILS', {})
    yield secret, real
    auth.totp_disable(rec['id'])


def test_sso_does_not_skip_two_factor(client, enrolled, admin_with_2fa):
    secret, real = admin_with_2fa
    r = client.get('/sso/callback?a=' + tok('valid'))
    assert r.headers['Location'] == '/?sso=2fa'
    me = client.get('/api/me')
    assert me.status_code == 401 and me.get_json()['sso_2fa'] is True   # NOT signed in yet
    assert client.get('/api/hosts').status_code == 401
    assert client.post('/api/sso/2fa', json={'code': '000000'}).status_code == 401
    assert client.get('/api/me').status_code == 401
    good = auth.totp_code(secret, int(real // 30) + 1)   # the enrolment step is spent
    r = client.post('/api/sso/2fa', json={'code': good})
    assert r.status_code == 200 and r.get_json()['user']['username'] == 'admin'
    assert client.get('/api/me').status_code == 200


def test_two_factor_step_needs_a_verified_assertion_first(client, enrolled, admin_with_2fa):
    secret, real = admin_with_2fa
    good = auth.totp_code(secret, int(real // 30) + 1)
    assert client.post('/api/sso/2fa', json={'code': good}).status_code == 401
    assert client.get('/api/me').status_code == 401


def test_two_factor_step_expires_and_locks(client, enrolled, admin_with_2fa, monkeypatch):
    from routes import sso as sso_routes
    client.get('/sso/callback?a=' + tok('valid'))
    for _ in range(account.TOTP_MAX_FAILS):
        assert client.post('/api/sso/2fa', json={'code': '000000'}).status_code == 401
    assert client.post('/api/sso/2fa', json={'code': '000000'}).status_code == 429
    monkeypatch.setattr(sso_routes.time, 'time', lambda: NOW + sso_routes.PENDING_TTL + 1)
    assert client.post('/api/sso/2fa', json={'code': '000000'}).status_code == 401
    assert client.get('/api/me').get_json()['sso_2fa'] is False


# ─── enrollment ───────────────────────────────────────────────────────
class _Resp:
    def __init__(self, body, status=200):
        self._body, self.status_code = body, status

    def json(self):
        if self._body is None:
            raise ValueError('not json')
        return self._body


def _issuer(monkeypatch, body, status=200, seen=None):
    def post(url, json=None, timeout=None, verify=True):
        if seen is not None:
            seen.update(url=url, json=json, verify=verify)
        return _Resp(body, status)
    monkeypatch.setattr(sso.requests, 'post', post)


def test_enroll_stores_what_the_issuer_returns(client, login, no_sso, monkeypatch):
    csrf = {'X-CSRF-Token': login('admin', 'testpass123')}
    seen = {}
    _issuer(monkeypatch, {'success': True, 'issuer': FX['issuer'], 'key': FX['pubkey'],
                          'kid': FX['kid'], 'audience': FX['audience']}, seen=seen)
    r = client.post('/api/sso/enroll', json={'issuer': FX['issuer'] + '/', 'code': 'nxe_abc'}, headers=csrf)
    assert r.status_code == 200, r.get_json()
    assert seen['url'] == FX['issuer'] + '/sso/enroll' and seen['verify'] is True
    assert seen['json'] == {'code': 'nxe_abc', 'callback': 'http://localhost/sso/callback'}
    st = client.get('/api/sso').get_json()
    assert st['configured'] and st['source'] == 'stored' and st['audience'] == FX['audience']
    # turning it off needs the password
    assert client.delete('/api/sso', json={'password': 'wrong'}, headers=csrf).status_code == 403
    assert sso.enabled()
    assert client.delete('/api/sso', json={'password': 'testpass123'}, headers=csrf).status_code == 200
    assert not sso.enabled()


def test_enroll_refusals(client, login, no_sso, monkeypatch):
    csrf = {'X-CSRF-Token': login('admin', 'testpass123')}
    post = lambda **b: client.post('/api/sso/enroll', json=b, headers=csrf)  # noqa: E731
    assert post(issuer='http://plain.example', code='x').status_code == 400     # https only
    assert post(issuer=FX['issuer'], code='').status_code == 400
    _issuer(monkeypatch, {'success': False, 'error': 'Unknown or expired code'}, 400)
    assert post(issuer=FX['issuer'], code='x').get_json()['error'] == 'Unknown or expired code'
    _issuer(monkeypatch, None, 502)
    assert 'JSON' in post(issuer=FX['issuer'], code='x').get_json()['error']
    _issuer(monkeypatch, {'success': True, 'issuer': FX['issuer'], 'key': 'short', 'audience': 'a'})
    assert 'Ed25519' in post(issuer=FX['issuer'], code='x').get_json()['error']
    assert not sso.enabled()


def test_enroll_is_admin_only_and_respects_the_env_lock(client, login, make_user, no_sso, monkeypatch):
    _rec, pw = make_user('sso-op', role='operator')
    csrf = {'X-CSRF-Token': login('sso-op', pw)}
    assert client.get('/api/sso').status_code == 403
    assert client.post('/api/sso/enroll', json={'issuer': FX['issuer'], 'code': 'x'}, headers=csrf).status_code == 403
    client.post('/api/logout', headers=csrf)
    csrf = {'X-CSRF-Token': login('admin', 'testpass123')}
    monkeypatch.setattr(sso, 'SSO_ISSUER', FX['issuer'])
    monkeypatch.setattr(sso, 'SSO_PUBKEY', FX['pubkey'])
    assert client.post('/api/sso/enroll', json={'issuer': FX['issuer'], 'code': 'x'}, headers=csrf).status_code == 409
    assert client.delete('/api/sso', json={'password': 'testpass123'}, headers=csrf).status_code == 409


def test_enrollment_is_in_the_backup(no_sso):
    """Stored in the settings row, so the encrypted state backup carries it."""
    settings.set_sso({'issuer': FX['issuer'], 'pubkey': FX['pubkey'], 'audience': 'a'})
    from store import db
    assert FX['pubkey'] in db.query_one('SELECT data_json FROM settings WHERE id=1')['data_json']
    settings.set_sso({})
