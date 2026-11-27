"""Shared credentials (operator)."""
from flask import Blueprint, request

import auth
import inventory
from routes.common import audit, err, ok

bp = Blueprint('credentials', __name__)


# ─── Shared credentials (operator) ────────────────────────────────────
@bp.route('/api/credentials')
@auth.require_operator
def api_creds_list():
    return ok(credentials=inventory.cred_list())


@bp.route('/api/credentials', methods=['POST'])
@auth.require_operator
def api_creds_create():
    import provision
    d = request.get_json(force=True, silent=True) or {}
    name = (d.get('name') or '').strip()
    kind = (d.get('kind') or 'ssh_key').strip()
    username = (d.get('username') or '').strip()
    if kind not in inventory.CRED_KINDS:
        return err(f'unknown credential kind: {kind}')
    if not name:
        return err('name is required')
    if any(c['name'] == name for c in inventory.cred_list()):
        return err('a credential with that name already exists')
    pub = ''
    if kind == 'password':
        password = d.get('password') or ''
        if not username or not password:
            return err('username and password are required')
        cid = inventory.cred_create(name, username=username, kind='password', password=password)
    else:
        key = d.get('ssh_key') or ''
        if not key.strip():
            return err('private key is required')
        try:
            pub = provision.derive_pubkey(key, comment=f'naa-{name}')
        except ValueError as e:
            return err(str(e))
        cid = inventory.cred_create(name, key, username, pub)
    audit('credential-create', f'{name} ({kind})')
    return ok(id=cid, kind=kind, public_key=pub)


@bp.route('/api/credentials/<cid>', methods=['DELETE'])
@auth.require_operator
def api_creds_delete(cid):
    cred = inventory.cred_get(cid)
    if not cred:
        return err('not found', 404)
    inventory.cred_delete(cid)
    audit('credential-delete', cred['name'])
    return ok()
