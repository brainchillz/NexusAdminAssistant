"""Scheduled jobs and the deferred-approval queue."""
import threading

from flask import Blueprint, g, request

import auth
import inventory
import schedule
from store import db
from routes.common import err, ok

bp = Blueprint('jobs', __name__)


# ─── scheduled jobs ───────────────────────────────────────────────────
def _job_visible(job):
    if g.user['role'] == 'admin':
        return True
    if job['created_by'] == g.user['id']:
        return True
    if job['host_id']:
        return bool(inventory.find_for_user(job['host_id'], g.user))
    return False


@bp.route('/api/jobs')
@auth.require_login
def api_jobs():
    return ok(jobs=[j for j in schedule.list_all() if _job_visible(j)])


@bp.route('/api/jobs', methods=['POST'])
@auth.require_operator
def api_job_create():
    d = request.get_json(force=True, silent=True) or {}
    if not d.get('name') or not d.get('instruction'):
        return err('name and instruction required')
    if d.get('kind') != 'once' and not schedule.is_valid_cron(d.get('schedule', '')):
        return err('invalid cron expression (need: min hour dom mon dow)')
    if d.get('host_id') and not inventory.find_for_user(d['host_id'], g.user):
        return err('host not found', 404)
    jid = schedule.create(d, created_by=g.user['id'])
    return ok(id=jid)


@bp.route('/api/jobs/<jid>', methods=['PUT'])
@auth.require_operator
def api_job_update(jid):
    job = schedule.get(jid)
    if not job or not _job_visible(job):
        return err('not found', 404)
    schedule.update(jid, request.get_json(force=True, silent=True) or {})
    return ok()


@bp.route('/api/jobs/<jid>', methods=['DELETE'])
@auth.require_operator
def api_job_delete(jid):
    job = schedule.get(jid)
    if not job or not _job_visible(job):
        return err('not found', 404)
    schedule.delete(jid)
    return ok()


@bp.route('/api/jobs/<jid>/run', methods=['POST'])
@auth.require_operator
def api_job_run(jid):
    job = schedule.get(jid)
    if not job or not _job_visible(job):
        return err('not found', 404)
    threading.Thread(target=schedule.run_job, args=(jid,), daemon=True).start()
    return ok(note='running now — refresh for the report')


# ─── deferred approvals ───────────────────────────────────────────────
def _deferred_in_scope(row_or_dict):
    """A pending action names a host and a command — both are disclosure, and
    denying someone else's is tampering. Gate the whole set by host scope."""
    hid = row_or_dict.get('host_id')
    return not hid or bool(inventory.find_for_user(hid, g.user))


@bp.route('/api/deferred')
@auth.require_login
def api_deferred():
    return ok(deferred=[d for d in schedule.list_deferred('pending')
                        if _deferred_in_scope(d)])


@bp.route('/api/deferred/<int:did>/approve', methods=['POST'])
@auth.require_operator
def api_deferred_approve(did):
    d = request.get_json(force=True, silent=True) or {}
    row = db.query_one('SELECT * FROM deferred_actions WHERE id=?', (did,))
    if not row or row['status'] != 'pending' or not _deferred_in_scope(row):
        return err('not found', 404)
    result = schedule.approve_deferred(did, g.user, add_to_allow=bool(d.get('add_to_allow')))
    return ok(result=result)


@bp.route('/api/deferred/<int:did>/deny', methods=['POST'])
@auth.require_operator
def api_deferred_deny(did):
    row = db.query_one('SELECT * FROM deferred_actions WHERE id=?', (did,))
    if not row or row['status'] != 'pending' or not _deferred_in_scope(row):
        return err('not found', 404)
    schedule.deny_deferred(did, g.user)
    return ok()
