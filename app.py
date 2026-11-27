"""Nexus Admin Assistant — Flask app.

Thin wiring layer: auth, users, inventory, LLM settings, conversations, and the
agent (send / SSE stream / confirm / stop). Logic lives in the tested modules
(auth, inventory, agent/*, store/*).
"""
import os
import secrets as _secrets
from datetime import timedelta

from flask import Flask, request, send_from_directory, session
from flask_sock import Sock

import auth
import config
import logs
import memory
import monitor
import routes
import schedule
import services
import telegrambot
from agent import core
from routes.common import err
from store import db

app = Flask(__name__, static_folder='static', template_folder='templates')
sock = Sock(app)
log = logs.get('web')
for _bp in routes.BLUEPRINTS:
    app.register_blueprint(_bp)
routes.shell.register(sock)


def boot(background=True):
    """Wire up storage + settings; start background workers unless told not to.

    Importing this module must NOT have side effects — it used to call boot() at
    import time, which created a database and an admin user and spawned the
    scheduler, monitor and Telegram pollers merely because something imported
    `app` (that is why the route tests never existed). The entrypoints call this
    explicitly; tests call boot(background=False).
    """
    config.load()
    db.configure(config.DB_FILE)
    auth.ensure_admin()
    memory.ensure_mission()
    app.secret_key = config.secret_key()
    app.permanent_session_lifetime = timedelta(hours=12)
    # session cookie hardening: never readable from JS, never sent cross-site,
    # and TLS-only when we're actually serving HTTPS
    app.config.update(SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE='Lax',
                      SESSION_COOKIE_SECURE=bool(config.TLS))
    if background:
        _single_instance_guard()
        # holding the lock proves no other process owns these runs, so any still
        # marked `running` died with the previous process
        try:
            n = core.recover_interrupted()
            if n:
                log.warning('%d agent run(s) were interrupted by the last restart', n)
        except Exception:  # noqa: BLE001 — recovery is bookkeeping, not a boot blocker
            log.exception('interrupted-run recovery failed')
        schedule.start_scheduler()
        monitor.start_monitor()
        services.start_checker()
        telegrambot.start_bridge()
    return app


def _single_instance_guard():
    """SQLite access here assumes ONE process (store.db serializes writes on a
    process-local lock, and the scheduler/monitor/Telegram pollers must be
    singletons). That was documented in comments only; make a second worker fail
    loudly instead of silently double-running every job."""
    import fcntl
    lock_path = os.path.join(config.DATA_DIR, 'naa.lock')
    fh = open(lock_path, 'w')  # noqa: SIM115 — held for the process lifetime
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit(
            f'Another Nexus Admin Assistant process holds {lock_path}.\n'
            'Run a SINGLE worker (gunicorn -w 1 --threads N): the scheduler, '
            'monitor and Telegram poller must not be duplicated.')
    fh.write(str(os.getpid()))
    fh.flush()
    globals()['_instance_lock'] = fh  # keep the fd alive


# ─── CSRF ─────────────────────────────────────────────────────────────
# Every mutating route is a cookie-authenticated JSON call, so a cross-origin
# form post could drive the agent as the logged-in user. Enforce a token that
# only same-origin JS can read (double-submit against the session).
CSRF_HEADER = 'X-CSRF-Token'
_CSRF_EXEMPT = {'account.api_login'}          # no session yet; nothing to forge with


@app.before_request
def _csrf_protect():
    if request.method in ('GET', 'HEAD', 'OPTIONS'):
        return None
    if request.endpoint in _CSRF_EXEMPT:
        return None
    if not session.get('uid'):
        return None                    # unauthenticated: nothing to abuse
    token = session.get('csrf')
    sent = request.headers.get(CSRF_HEADER, '')
    if not token or not _secrets.compare_digest(str(token), str(sent)):
        return err('CSRF token missing or invalid', 403)
    return None


# ─── static / index ───────────────────────────────────────────────────
@app.route('/')
def index():
    return send_from_directory('templates', 'index.html')


if __name__ == '__main__':
    boot()
    kwargs = {'host': '0.0.0.0', 'port': config.PORT, 'threaded': True}
    if config.TLS:
        kwargs['ssl_context'] = (config.TLS_CERT, config.TLS_KEY)
    app.run(**kwargs)
