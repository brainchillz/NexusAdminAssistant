"""Optional single sign-on: verify an assertion from a Nexus SSO issuer.

OFF unless an issuer is configured, and off is the default. Unconfigured, the
callback answers 404, the login screen shows no button and nothing else in the
app takes a different branch.

Deliberately narrow. An assertion is accepted at exactly ONE endpoint,
/sso/callback, where it is exchanged for an ordinary session cookie. It is
never a bearer credential for the API.

What a verified assertion can do:
  * It names a subject. That subject must ALREADY be a user here — SSO grants
    access to accounts that exist, it never creates them.
  * It carries no role and no tag scope. The local user record decides both,
    exactly as it does after a password login.
  * It replaces the PASSWORD, not the second factor. An account with two-factor
    turned on is still asked for its code (routes/sso.py). This app runs
    commands on hosts, so the issuer's sign-in alone must not be enough for an
    account whose owner asked for more.
So the worst a compromised issuer can do is sign in as an existing user without
two-factor; it cannot invent an admin.

Configuration, and the ENVIRONMENT WINS:
  * NAA_SSO_ISSUER / NAA_SSO_PUBKEY / NAA_SSO_KID / NAA_SSO_AUDIENCE fix the
    decision at install time; the UI can then only report it.
  * Otherwise an admin enrolls from Settings with a one-time code minted at the
    issuer. That is stored in the settings row of the database, so it is in the
    encrypted backup and survives a container rebuild.
"""
import base64
import json
import os
import socket
import threading
import time
from urllib.parse import urlencode

import requests

import ed25519
from store import settings

ALG = 'EdDSA'
TYP = 'nxa'
CLOCK_SKEW = 30

SSO_ISSUER = os.environ.get('NAA_SSO_ISSUER', '').rstrip('/')
SSO_PUBKEY = os.environ.get('NAA_SSO_PUBKEY', '')
SSO_KID = os.environ.get('NAA_SSO_KID', '')
# The audience id registered for this app at the issuer.
SSO_AUDIENCE = os.environ.get('NAA_SSO_AUDIENCE', '')


def config():
    """The active configuration, or None."""
    if SSO_ISSUER:
        return {'issuer': SSO_ISSUER, 'pubkey': SSO_PUBKEY, 'kid': SSO_KID,
                'audience': SSO_AUDIENCE or socket.gethostname(), 'source': 'env'}
    s = settings.get_sso()
    if s.get('issuer') and s.get('pubkey'):
        return {'issuer': str(s['issuer']).rstrip('/'), 'pubkey': str(s['pubkey']),
                'kid': str(s.get('kid') or ''),
                'audience': str(s.get('audience') or socket.gethostname()),
                'source': 'stored'}
    return None


def locked():
    """True when the environment fixes this and the UI must not edit it."""
    return bool(SSO_ISSUER)


def _pubkey_bytes(cfg):
    s = (cfg or {}).get('pubkey', '')
    try:
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    except Exception:  # noqa: BLE001 — any malformed key is simply "not configured"
        return b''


def enabled():
    """True only when fully configured. A half-configured install behaves as if
    SSO were off rather than failing at sign-in time."""
    cfg = config()
    return bool(cfg) and len(_pubkey_bytes(cfg)) == 32


def login_hint():
    """What the login screen needs to offer SSO. Public values only — this is
    served to unauthenticated callers."""
    cfg = config() or {}
    return {'issuer': cfg.get('issuer', ''), 'audience': cfg.get('audience', '')}


def authorize_url(next_path='/'):
    cfg = config() or {}
    return (cfg.get('issuer', '') + '/sso/authorize?'
            + urlencode({'aud': cfg.get('audience', ''), 'next': safe_next(next_path)}))


def redeem(issuer, code, callback, verify_tls=True, timeout=15):
    """Redeem a one-time enrollment code at `issuer`.

    Returns (result, None) or (None, error). The response carries the public key
    this app will trust from then on, so the issuer's certificate IS verified by
    default: whoever answers this request decides who can sign in here. An
    issuer on a self-signed certificate needs the admin to say so explicitly.
    """
    try:
        r = requests.post(issuer.rstrip('/') + '/sso/enroll',
                          json={'code': code, 'callback': callback},
                          timeout=timeout, verify=verify_tls)
    except requests.exceptions.SSLError:
        return None, ("The issuer's certificate could not be verified. If it is "
                      'self-signed, tick "skip certificate check" and try again.')
    except requests.RequestException as ex:
        return None, f'Could not reach the issuer: {ex.__class__.__name__}'
    try:
        data = r.json()
    except ValueError:
        return None, f'The issuer did not answer with JSON (HTTP {r.status_code})'
    if not isinstance(data, dict) or not data.get('success'):
        return None, ((data.get('error') if isinstance(data, dict) else None)
                      or f'The issuer refused the code (HTTP {r.status_code})')
    for k in ('issuer', 'key', 'audience'):
        if not data.get(k):
            return None, f'The issuer response was missing {k!r}'
    key = str(data['key'])
    if len(_pubkey_bytes({'pubkey': key})) != 32:
        return None, 'The issuer sent a key that is not an Ed25519 public key'
    return data, None


def save_stored(issuer, pubkey, kid, audience):
    settings.set_sso({'issuer': str(issuer).rstrip('/'), 'pubkey': pubkey,
                      'kid': kid or '', 'audience': audience})


def clear_stored():
    settings.set_sso({})


def safe_next(value):
    """Reduce a caller-supplied path to something same-site. Anything that
    could send the browser elsewhere collapses to '/'."""
    if not value or not isinstance(value, str) or len(value) > 512:
        return '/'
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        return '/'
    value = value.replace('\\', '/')
    if not value.startswith('/') or value.startswith('//'):
        return '/'
    return value


# ─── replay cache ─────────────────────────────────────────────────────
# Assertions are single-use. The cache only has to outlive an assertion's own
# lifetime, so entries are dropped once they could no longer verify anyway.
# In-process is correct here: the app is a single worker by construction.
_seen = {}
_seen_lock = threading.Lock()


def _remember(jti, exp, now):
    """Record a jti as spent. False if it was already spent."""
    with _seen_lock:
        for k, v in list(_seen.items()):
            if v <= now:
                del _seen[k]
        if jti in _seen:
            return False
        _seen[jti] = exp
        return True


def _b64u_decode(s):
    s = s.encode() if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b'=' * (-len(s) % 4))


def verify(token, now=None):
    """Verify an assertion and return its subject, or None.

    Never raises: every rejection returns None, so the caller can hand it
    whatever arrived in the query string.
    """
    cfg = config()
    key = _pubkey_bytes(cfg)
    if not cfg or len(key) != 32:
        return None
    now = int(now if now is not None else time.time())
    if not token or not isinstance(token, str) or token.count('.') != 2:
        return None
    h_b64, p_b64, s_b64 = token.split('.')
    try:
        header = json.loads(_b64u_decode(h_b64))
        payload = json.loads(_b64u_decode(p_b64))
        sig = _b64u_decode(s_b64)
    except Exception:  # noqa: BLE001 — malformed input is a rejection, not an error
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    # The algorithm is pinned, so "alg": "none" and HMAC key confusion are not
    # reachable. There is no kid-directed key lookup: one trusted key.
    if header.get('alg') != ALG or header.get('typ') != TYP:
        return None
    if cfg.get('kid') and header.get('kid') != cfg['kid']:
        return None
    if not ed25519.verify(key, (h_b64 + '.' + p_b64).encode(), sig):
        return None

    # Claims are trusted only after the signature checks out.
    if payload.get('iss') != cfg['issuer'] or payload.get('aud') != cfg['audience']:
        return None
    exp, iat = payload.get('exp'), payload.get('iat')
    if not isinstance(exp, int) or not isinstance(iat, int):
        return None
    if now >= exp or iat > now + CLOCK_SKEW:
        return None
    sub = payload.get('sub')
    if not isinstance(sub, str) or not sub:
        return None
    jti = payload.get('jti')
    if not isinstance(jti, str) or not jti or not _remember(jti, exp, now):
        return None
    return sub
