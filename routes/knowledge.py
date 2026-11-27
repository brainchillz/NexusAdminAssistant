"""Memory and the skills/playbook library."""
from flask import Blueprint, g, request

import auth
import inventory
import memory
import skills
from routes.common import err, ok

bp = Blueprint('knowledge', __name__)


# ─── memory ───────────────────────────────────────────────────────────
@bp.route('/api/memories')
@auth.require_login
def api_memories():
    host_id = request.args.get('host_id')
    out = {'mission': memory.get_mission(), 'global': memory.list_global(exclude_mission=True)}
    if host_id:
        if not inventory.find_for_user(host_id, g.user):
            return err('host not found', 404)
        out['host'] = memory.list_host(host_id)
    return ok(**out)


@bp.route('/api/memories', methods=['POST'])
@auth.require_operator
def api_memory_create():
    d = request.get_json(force=True, silent=True) or {}
    host_id = None
    if d.get('scope') == 'host':
        host_id = d.get('host_id')
        if not host_id or not inventory.find_for_user(host_id, g.user):
            return err('host not found', 404)
    mid = memory.create(d.get('kind', 'fact'), (d.get('title') or '').strip(),
                        (d.get('body') or '').strip(), host_id)
    return ok(id=mid)


@bp.route('/api/memories/<int:mid>', methods=['PUT'])
@auth.require_operator
def api_memory_update(mid):
    d = request.get_json(force=True, silent=True) or {}
    memory.update(mid, title=d.get('title'), body=d.get('body'), kind=d.get('kind'))
    return ok()


@bp.route('/api/memories/<int:mid>', methods=['DELETE'])
@auth.require_operator
def api_memory_delete(mid):
    memory.delete(mid)
    return ok()


@bp.route('/api/memories/mission', methods=['PUT'])
@auth.require_operator
def api_mission_set():
    d = request.get_json(force=True, silent=True) or {}
    memory.set_mission((d.get('body') or '').strip())
    return ok()


# ─── skills / playbooks ───────────────────────────────────────────────
@bp.route('/api/skills')
@auth.require_login
def api_skills():
    out = skills.list_all()
    for s in out:                       # advisory: blocking-step warnings for the approver
        s['warnings'] = skills.lint(s.get('body', ''))
    return ok(skills=out)


@bp.route('/api/skills', methods=['POST'])
@auth.require_operator
def api_skill_create():
    d = request.get_json(force=True, silent=True) or {}
    try:
        sid = skills.save(d.get('name', ''), d.get('description', ''), d.get('body', ''),
                          d.get('params'), approved=bool(d.get('approved')))
    except ValueError as e:
        return err(str(e))
    return ok(id=sid)


@bp.route('/api/skills/<int:sid>', methods=['PUT'])
@auth.require_operator
def api_skill_update(sid):
    d = request.get_json(force=True, silent=True) or {}
    if 'approved' in d:
        skills.set_approved(sid, bool(d['approved']))
    skills.update(sid, name=d.get('name'), description=d.get('description'), body=d.get('body'))
    return ok()


@bp.route('/api/skills/<int:sid>', methods=['DELETE'])
@auth.require_operator
def api_skill_delete(sid):
    skills.delete(sid)
    return ok()
