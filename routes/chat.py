"""Conversations and the agent run API (send / stream / confirm / stop)."""
import json
import queue
import secrets as _secrets

from flask import Blueprint, Response, g, request

import auth
import inventory
from agent import core
from store import db
from routes.common import err, ok, now as _now

bp = Blueprint('chat', __name__)


# ─── conversations ────────────────────────────────────────────────────
def _can_see_convo(convo):
    """Transcripts hold command output from the hosts they ran against, so the
    host tag-scope has to apply here too — otherwise /api/conversations/<id>
    hands any logged-in user (viewers included) the full output of runs against
    hosts they can't even list. Admins see everything; everyone else sees their
    own conversations, and only while the host is still in their scope."""
    if g.user['role'] == 'admin':
        return True
    if convo.get('user_id') != g.user['id']:
        return False
    hid = convo.get('host_id')
    return not hid or bool(inventory.find_for_user(hid, g.user))


@bp.route('/api/conversations')
@auth.require_login
def api_convos():
    host_id = request.args.get('host_id')
    if host_id:
        rows = db.query('SELECT * FROM conversations WHERE host_id=? ORDER BY updated_at DESC',
                        (host_id,))
    else:
        rows = db.query('SELECT * FROM conversations ORDER BY updated_at DESC LIMIT 200')
    visible = [r for r in rows if _can_see_convo(r)][:100]
    return ok(conversations=[_convo_public(r) for r in visible])


@bp.route('/api/conversations', methods=['POST'])
@auth.require_login
def api_convo_create():
    d = request.get_json(force=True, silent=True) or {}
    host_id = d.get('host_id')
    if host_id and not inventory.find_for_user(host_id, g.user):
        return err('host not found', 404)
    cid = _secrets.token_hex(8)
    db.execute('INSERT INTO conversations(id, host_id, user_id, title, created_at, updated_at)'
               ' VALUES(?,?,?,?,?,?)',
               (cid, host_id, g.user['id'], d.get('title', core.DEFAULT_TITLE), _now(), _now()))
    return ok(id=cid)


@bp.route('/api/conversations/<cid>')
@auth.require_login
def api_convo_get(cid):
    convo = db.query_one('SELECT * FROM conversations WHERE id=?', (cid,))
    if not convo or not _can_see_convo(convo):
        return err('not found', 404)          # invisible, not forbidden
    msgs = db.query('SELECT role, content, tool_calls_json, created_at FROM messages'
                    ' WHERE conversation_id=? ORDER BY id', (cid,))
    return ok(conversation=_convo_public(convo), messages=msgs,
              usage=core.usage_for(cid))


@bp.route('/api/conversations/<cid>', methods=['PUT'])
@auth.require_login
def api_convo_update(cid):
    convo = db.query_one('SELECT * FROM conversations WHERE id=?', (cid,))
    if not convo or not _can_see_convo(convo):
        return err('not found', 404)
    d = request.get_json(force=True, silent=True) or {}
    if 'host_id' in d:
        hid = d['host_id']
        if hid and not inventory.find_for_user(hid, g.user):
            return err('host not found', 404)
        db.execute('UPDATE conversations SET host_id=?, updated_at=? WHERE id=?', (hid, _now(), cid))
    if 'title' in d:
        db.execute('UPDATE conversations SET title=? WHERE id=?', (d['title'], cid))
    return ok()


def _owns_convo(convo):
    """A user may delete their own conversations; admins may delete any."""
    return g.user['role'] == 'admin' or convo.get('user_id') == g.user['id']


@bp.route('/api/conversations/<cid>', methods=['DELETE'])
@auth.require_login
def api_convo_delete(cid):
    convo = db.query_one('SELECT * FROM conversations WHERE id=?', (cid,))
    if not convo:
        return err('not found', 404)
    if not _owns_convo(convo):
        return err('not found', 404)          # invisible, not forbidden
    # (deletion is deliberately NOT gated on host scope: losing scope to a host
    # shouldn't strand your own conversations.)
    if cid in core.active_conversation_ids():
        return err('that conversation has a run in progress — stop it first', 409)
    db.execute('DELETE FROM conversations WHERE id=?', (cid,))  # messages cascade
    return ok()


@bp.route('/api/conversations/clear', methods=['POST'])
@auth.require_login
def api_convos_clear():
    """Delete the caller's conversations, skipping any with a run in progress.
    Scoped to a host when host_id is given (matches the list pane); admins clear
    everyone's, others only their own. Reports counts deleted vs kept."""
    d = request.get_json(force=True, silent=True) or {}
    host_id = d.get('host_id')
    where, params = [], []
    if host_id:
        where.append('host_id=?')
        params.append(host_id)
    if g.user['role'] != 'admin':
        where.append('user_id=?')
        params.append(g.user['id'])
    sql = 'SELECT id FROM conversations'
    if where:
        sql += ' WHERE ' + ' AND '.join(where)
    active = core.active_conversation_ids()
    deleted = skipped = 0
    for r in db.query(sql, params):
        if r['id'] in active:
            skipped += 1
            continue
        db.execute('DELETE FROM conversations WHERE id=?', (r['id'],))
        deleted += 1
    return ok(deleted=deleted, skipped=skipped)


def _convo_public(r):
    return {'id': r['id'], 'host_id': r['host_id'], 'title': r['title'],
            'updated_at': r['updated_at']}


# ─── agent ────────────────────────────────────────────────────────────
@bp.route('/api/agent/send', methods=['POST'])
@auth.require_operator
def api_agent_send():
    d = request.get_json(force=True, silent=True) or {}
    cid = d.get('conversation_id')
    message = (d.get('message') or '').strip()
    convo = db.query_one('SELECT * FROM conversations WHERE id=?', (cid,))
    if not convo or not _can_see_convo(convo):
        return err('conversation not found', 404)
    if not message:
        return err('empty message')
    host = None
    secrets = None
    if convo['host_id']:
        host = inventory.find_for_user(convo['host_id'], g.user)
        if not host:
            return err('host not found or out of scope', 404)
        secrets = inventory.secrets_for(host)
    # persist the user turn, then start the run
    db.execute('INSERT INTO messages(conversation_id, role, content, created_at)'
               ' VALUES(?,?,?,?)', (cid, 'user', message, _now()))
    # name a still-unnamed conversation after its first user message
    if (convo['title'] or '').strip() in ('', core.DEFAULT_TITLE):
        db.execute('UPDATE conversations SET title=?, updated_at=? WHERE id=?',
                   (core.derive_title(message), _now(), cid))
    else:
        db.execute('UPDATE conversations SET updated_at=? WHERE id=?', (_now(), cid))
    try:
        run = core.start(convo, host, secrets, g.user)
    except core.Draining as e:
        return err(str(e), 503)
    return ok(run_id=run.id)


@bp.route('/api/agent/stream/<run_id>')
@auth.require_login
def api_agent_stream(run_id):
    run = core.get(run_id)
    if not run:
        return err('run not found or finished', 404)
    if run.user and run.user['id'] != g.user['id'] and g.user['role'] != 'admin':
        return err('forbidden', 403)

    def gen():
        yield 'retry: 2000\n\n'
        while True:
            try:
                ev = run.q.get(timeout=15)
            except queue.Empty:
                yield ': keepalive\n\n'
                if run.finished:
                    break
                continue
            yield f'data: {json.dumps(ev)}\n\n'
            if ev['type'] == 'done':
                break
        core.cleanup(run_id)
    return Response(gen(), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


@bp.route('/api/agent/confirm', methods=['POST'])
@auth.require_operator
def api_agent_confirm():
    d = request.get_json(force=True, silent=True) or {}
    run = core.get(d.get('run_id'))
    if run and not core.may_control(run, g.user):
        return err('forbidden', 403)
    okc = core.confirm(d.get('run_id'), d.get('call_id'), d.get('decision', 'deny'),
                       command=d.get('command'), user=g.user)
    return ok() if okc else err('no pending confirmation', 404)


@bp.route('/api/agent/stop', methods=['POST'])
@auth.require_operator
def api_agent_stop():
    d = request.get_json(force=True, silent=True) or {}
    run = core.get(d.get('run_id'))
    if run and not core.may_control(run, g.user):
        return err('forbidden', 403)
    return ok() if core.stop(d.get('run_id'), user=g.user) else err('run not found', 404)
