"""Application & service checks."""
from flask import Blueprint, g, request

import auth
import inventory
import services
from routes.common import err, ok, log

bp = Blueprint('checks', __name__)


# ─── service checks ───────────────────────────────────────────────────
def _check_visible(c):
    """A check is visible when its pinned host is in scope (or it pins none)."""
    if g.user['role'] == 'admin' or not c.get('host_id'):
        return True
    return bool(inventory.find_for_user(c['host_id'], g.user))


@bp.route('/api/checks')
@auth.require_login
def api_checks():
    return ok(checks=[c for c in services.list_all() if _check_visible(c)])


@bp.route('/api/checks', methods=['POST'])
@auth.require_operator
def api_check_create():
    d = request.get_json(force=True, silent=True) or {}
    if not (d.get('name') or '').strip():
        return err('name is required')
    if not (d.get('target') or '').strip():
        return err('target is required (a URL, address or host:port to probe)')
    if d.get('host_id') and not inventory.find_for_user(d['host_id'], g.user):
        return err('host not found', 404)
    if d.get('auto_fix') and not d.get('host_id'):
        return err('autonomous troubleshooting needs a host — pin the check to the '
                   'host the service runs on')
    cid = services.create(d, created_by=g.user['id'])
    log.info('check created %s by %s', d.get('name'), g.user['username'])
    return ok(id=cid)


@bp.route('/api/checks/<cid>', methods=['PUT'])
@auth.require_operator
def api_check_update(cid):
    c = services.get(cid)
    if not c or not _check_visible(c):
        return err('not found', 404)
    d = request.get_json(force=True, silent=True) or {}
    if d.get('host_id') and not inventory.find_for_user(d['host_id'], g.user):
        return err('host not found', 404)
    if d.get('auto_fix') and not (d.get('host_id') or c['host_id']):
        return err('autonomous troubleshooting needs a host — pin the check to the '
                   'host the service runs on')
    services.update(cid, d)
    return ok()


@bp.route('/api/checks/<cid>', methods=['DELETE'])
@auth.require_operator
def api_check_delete(cid):
    c = services.get(cid)
    if not c or not _check_visible(c):
        return err('not found', 404)
    services.delete(cid)
    return ok()


@bp.route('/api/checks/<cid>/run', methods=['POST'])
@auth.require_operator
def api_check_run(cid):
    """Probe now. Deliberately does NOT trigger auto-fix: a manual 'test this
    check' click should tell you what's happening, not start repairing things."""
    c = services.get(cid)
    if not c or not _check_visible(c):
        return err('not found', 404)
    return ok(check=services.run_check(cid, allow_auto_fix=False))


@bp.route('/api/checks/<cid>/history')
@auth.require_login
def api_check_history(cid):
    c = services.get(cid)
    if not c or not _check_visible(c):
        return err('not found', 404)
    return ok(history=services.history(cid, limit=int(request.args.get('limit', 100))))


@bp.route('/api/checks/probe', methods=['POST'])
@auth.require_operator
def api_check_probe():
    """Try a probe without saving it — the 'Test' button in the editor."""
    d = request.get_json(force=True, silent=True) or {}
    return ok(result=services.probe_once(
        d.get('kind', 'https'), d.get('target', ''), int(d.get('port') or 0),
        min(int(d.get('timeout_s') or 10), 30), d.get('options') or {}))
