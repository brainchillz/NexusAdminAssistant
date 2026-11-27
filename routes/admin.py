"""Admin-only: LLM/search/notify/Telegram settings, backup/restore, TLS, audit."""
import os
import threading
import time

from flask import Blueprint, Response, g, request

import auth
import config
from agent import core, llm
from store import db, settings
from routes.common import err, log, ok

bp = Blueprint('admin', __name__)


# ─── LLM settings (admin) ─────────────────────────────────────────────
@bp.route('/api/settings/llm')
@auth.require_admin
def api_llm_get():
    return ok(llm=settings.public_llm())


@bp.route('/api/settings/llm', methods=['PUT'])
@auth.require_admin
def api_llm_set():
    settings.set_llm(request.get_json(force=True, silent=True) or {})
    return ok(llm=settings.public_llm())


@bp.route('/api/settings/llm/test', methods=['POST'])
@auth.require_admin
def api_llm_test():
    # allow testing posted config without saving first
    d = request.get_json(force=True, silent=True) or {}
    if d.get('base_url') or d.get('model') or d.get('provider'):
        settings.set_llm(d)
    return ok(result=llm.test_connection())


@bp.route('/api/settings/search')
@auth.require_admin
def api_search_get():
    return ok(search=settings.public_search())


@bp.route('/api/settings/search', methods=['PUT'])
@auth.require_admin
def api_search_set():
    settings.set_search(request.get_json(force=True, silent=True) or {})
    return ok(search=settings.public_search())


@bp.route('/api/settings/notify')
@auth.require_admin
def api_notify_get():
    return ok(notify=settings.public_notify())


@bp.route('/api/settings/notify', methods=['PUT'])
@auth.require_admin
def api_notify_set():
    settings.set_notify(request.get_json(force=True, silent=True) or {})
    return ok(notify=settings.public_notify())


@bp.route('/api/settings/telegram')
@auth.require_admin
def api_telegram_get():
    return ok(telegram=settings.public_telegram(),
              users=[u['username'] for u in auth.list_users()])


@bp.route('/api/settings/telegram', methods=['PUT'])
@auth.require_admin
def api_telegram_set():
    d = request.get_json(force=True, silent=True) or {}
    # normalize whitelist to ints where possible
    wl = []
    for x in d.get('whitelist', []):
        x = str(x).strip()
        if x:
            wl.append(int(x) if x.isdigit() else x)
    settings.set_telegram({'enabled': d.get('enabled'), 'token': d.get('token'),
                           'whitelist': wl, 'act_as': d.get('act_as', '')})
    return ok(telegram=settings.public_telegram())


# ─── active runs / drain (admin) ──────────────────────────────────────
def _busy_guard(force):
    """Restarting the worker kills in-flight agent runs. Refuse while any are
    active unless the admin explicitly forces it."""
    active = core.active_runs()
    if active and not force:
        who = ', '.join(sorted({a['host'] or a['user'] or a['kind'] for a in active}))
        return err(f'{len(active)} agent run(s) in progress ({who}) — a restart would cut '
                   'them off. Wait for them to finish or stop them, then try again.', 409)
    return None


@bp.route('/api/admin/runs')
@auth.require_admin
def api_admin_runs():
    """What a restart would interrupt right now."""
    return ok(active=core.active_runs(), draining=core.is_draining())


@bp.route('/api/admin/drain', methods=['POST'])
@auth.require_admin
def api_admin_drain():
    """Stop (or resume) accepting new runs ahead of a planned restart. In-flight
    runs continue; poll /api/admin/runs until `active` is empty."""
    on = bool((request.get_json(force=True, silent=True) or {}).get('on', True))
    if on:
        core.begin_drain()
    else:
        core.end_drain()
    log.info('drain %s by %s', 'started' if on else 'cancelled', g.user['username'])
    return ok(draining=core.is_draining(), active=core.active_runs())


# ─── app-state backup / restore (admin) ───────────────────────────────
@bp.route('/api/backup', methods=['POST'])
@auth.require_admin
def api_backup():
    import backup
    passphrase = (request.get_json(force=True, silent=True) or {}).get('passphrase', '')
    try:
        blob = backup.create_backup(passphrase)
    except ValueError as e:
        return err(str(e))
    return Response(blob, mimetype='application/octet-stream',
                    headers={'Content-Disposition': 'attachment; filename=nexus-admin-assistant.naabk'})


@bp.route('/api/restore', methods=['POST'])
@auth.require_admin
def api_restore():
    import backup
    f = request.files.get('file')
    passphrase = request.form.get('passphrase', '')
    if not f:
        return err('no backup file uploaded')
    busy = _busy_guard(request.form.get('force'))
    if busy:
        return busy
    try:
        backup.restore_backup(f.read(), passphrase)
    except ValueError as e:
        return err(str(e))
    # replaced state files are only picked up on a fresh process; exit the worker
    # so the supervisor (gunicorn/docker/systemd) respawns it and re-loads them.
    def _restart():
        time.sleep(1.5)
        os._exit(0)
    threading.Thread(target=_restart, daemon=True).start()
    return ok(note='State restored — the service is restarting. Reload in a few seconds.')


# ─── TLS certificate management (admin) ───────────────────────────────
@bp.route('/api/settings/tls')
@auth.require_admin
def api_tls_info():
    import tls
    return ok(**tls.cert_info())


@bp.route('/api/tls/cert', methods=['POST'])
@auth.require_admin
def api_tls_upload():
    import tls
    d = request.get_json(force=True, silent=True) or {}
    okd, e = tls.validate_and_install_cert(d.get('cert'), d.get('key'))
    if not okd:
        return err(e)
    return ok(restart_required=True,
              note='Certificate installed. Click Apply to restart and serve it.')


@bp.route('/api/tls/regenerate', methods=['POST'])
@auth.require_admin
def api_tls_regenerate():
    import tls
    okd, e = tls.generate_self_signed()
    if not okd:
        return err('Failed to generate certificate: ' + e, 500)
    return ok(restart_required=True,
              note='Self-signed certificate generated. Click Apply to restart and serve it.')


@bp.route('/api/tls/apply', methods=['POST'])
@auth.require_admin
def api_tls_apply():
    # gunicorn wraps the listening socket with the SSL context once at worker
    # startup, so bouncing the worker (supervisor respawns it) reloads the cert.
    if not config.TLS:
        return err('TLS is not enabled on this instance — set NAA_TLS=1 and restart '
                   'the service/container to serve HTTPS.')
    busy = _busy_guard((request.get_json(force=True, silent=True) or {}).get('force'))
    if busy:
        return busy
    def _restart():
        time.sleep(1.0)
        os._exit(0)
    threading.Thread(target=_restart, daemon=True).start()
    return ok(note='Restarting to load the certificate — reload the page in a few seconds.')


# ─── audit (admin) ────────────────────────────────────────────────────
@bp.route('/api/audit')
@auth.require_admin
def api_audit():
    rows = db.query('SELECT * FROM audit ORDER BY id DESC LIMIT 500')
    return ok(audit=rows)
