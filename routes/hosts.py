"""Inventory: hosts, health, docs, key provisioning, change journal."""
from flask import Blueprint, g, request

import changes
import inventory
import monitor
from store import db

import auth
from routes.common import audit, err, ok

bp = Blueprint('hosts', __name__)


# ─── hosts / inventory ────────────────────────────────────────────────
@bp.route('/api/hosts')
@auth.require_login
def api_hosts():
    hosts = inventory.list_for_user(g.user)
    for h in hosts:
        snap = monitor.snapshot(h['id'])
        if snap:
            h['status'] = snap['status']
            h['issues'] = [t for _, t in snap['issues']]
            h['metrics'] = snap['metrics']
        else:
            h['status'] = 'unknown'
            h['issues'] = []
    return ok(hosts=hosts)


@bp.route('/api/hosts/<hid>/health')
@auth.require_login
def api_host_health(hid):
    if not inventory.find_for_user(hid, g.user):
        return err('not found', 404)
    snap = monitor.snapshot(hid)
    rows = db.query('SELECT ts, reachable, cpu, mem, disk, load1 FROM host_metrics '
                    'WHERE host_id=? ORDER BY id DESC LIMIT 60', (hid,))
    return ok(snapshot=snap, history=list(reversed(rows)))


@bp.route('/api/hosts/<hid>/poll', methods=['POST'])
@auth.require_operator
def api_host_poll(hid):
    rec = inventory.find_for_user(hid, g.user)
    if not rec:
        return err('not found', 404)
    return ok(snapshot=monitor.poll_host(rec))


@bp.route('/api/hosts/<hid>/doc')
@auth.require_login
def api_host_doc(hid):
    if not inventory.find_for_user(hid, g.user):
        return err('not found', 404)
    return ok(**inventory.get_doc(hid))


@bp.route('/api/hosts/<hid>/doc', methods=['PUT'])
@auth.require_operator
def api_host_doc_set(hid):
    if not inventory.find_for_user(hid, g.user):
        return err('not found', 404)
    inventory.set_doc(hid, (request.get_json(force=True, silent=True) or {}).get('doc', ''))
    return ok()


@bp.route('/api/hosts/<hid>/provision-key', methods=['POST'])
@auth.require_operator
def api_provision_key(hid):
    """Generate an Ed25519 keypair, deploy the pubkey over current creds, and
    switch the host to key auth."""
    import provision
    from agent.tools import ssh as sshmod
    rec = inventory.find_for_user(hid, g.user)
    if not rec:
        return err('not found', 404)
    d = request.get_json(force=True, silent=True) or {}
    secrets = inventory.secrets_for(rec)
    if not (secrets.get('password') or secrets.get('ssh_key')):
        return err('the host needs a password or an existing key to deploy a new one')
    priv, pub = provision.gen_ed25519(f"naa-{rec['name']}")
    dep = provision.deploy_pubkey(rec, secrets, pub)
    if 'KEY_INSTALLED' not in (dep.get('output') or ''):
        return err(f"key deploy failed: {dep.get('error') or (dep.get('output') or '')[:200]}")
    test = sshmod.test_connection(rec, {'username': rec['username'], 'ssh_key': priv})
    if not test['ok']:
        return err(f"key deployed but key-auth test failed: {test.get('error')}")
    inventory.update(hid, {'ssh_key': priv})   # switch the host to the new key
    result = {'os': test['os'], 'pub': pub}
    if d.get('nopasswd_sudo'):
        s = provision.setup_nopasswd_sudo(rec, secrets, rec['username'])
        result['nopasswd_sudo'] = 'SUDO_OK' in (s.get('output') or '')
    inventory.touch(hid)
    audit('provision-key', rec['name'], host_id=hid)
    return ok(result=result)


@bp.route('/api/hosts/<hid>/deploy-credential', methods=['POST'])
@auth.require_operator
def api_deploy_credential(hid):
    """Push a shared credential's PUBLIC key to the host's authorized_keys over
    the host's current working creds, verify key auth with the credential's
    private key, then attach the credential to the host."""
    import provision
    from agent.tools import ssh as sshmod
    rec = inventory.find_for_user(hid, g.user)
    if not rec:
        return err('not found', 404)
    d = request.get_json(force=True, silent=True) or {}
    cid = d.get('credential_id') or rec.get('credential_id') or ''
    cred = inventory.cred_get(cid) if cid else None
    if not cred:
        return err('pick a shared credential first')
    if inventory.cred_kind(cred) != 'ssh_key':
        return err('only SSH-key credentials can be deployed — a password credential '
                   'needs nothing installed on the host; just save the host with it selected')
    secrets = inventory.secrets_for(rec)
    if not (secrets.get('password') or secrets.get('ssh_key')):
        return err('the host needs a working password or key to deploy the credential with')
    dep = provision.deploy_pubkey(rec, secrets, cred['public_key'])
    if 'KEY_INSTALLED' not in (dep.get('output') or ''):
        return err(f"key deploy failed: {dep.get('error') or (dep.get('output') or '')[:200]}")
    username = rec.get('username') or cred.get('username') or ''
    test = sshmod.test_connection(rec, {'username': username,
                                        'ssh_key': inventory.cred_key(cid)})
    if not test['ok']:
        return err(f"key deployed but key-auth test failed: {test.get('error')}")
    inventory.update(hid, {'credential_id': cid})
    inventory.touch(hid)
    audit('deploy-credential', f"{cred['name']} -> {rec['name']}", host_id=hid)
    return ok(result={'os': test['os']})


@bp.route('/api/hosts', methods=['POST'])
@auth.require_operator
def api_hosts_create():
    d = request.get_json(force=True, silent=True) or {}
    if not d.get('name') or not d.get('address'):
        return err('name and address are required')
    hid = inventory.create(d)
    return ok(id=hid)


@bp.route('/api/hosts/<hid>', methods=['PUT'])
@auth.require_operator
def api_hosts_update(hid):
    if not inventory.find_for_user(hid, g.user):
        return err('not found', 404)
    inventory.update(hid, request.get_json(force=True, silent=True) or {})
    return ok()


@bp.route('/api/hosts/<hid>', methods=['DELETE'])
@auth.require_operator
def api_hosts_delete(hid):
    if not inventory.find_for_user(hid, g.user):
        return err('not found', 404)
    inventory.delete(hid)
    return ok()


@bp.route('/api/hosts/<hid>/test', methods=['POST'])
@auth.require_operator
def api_hosts_test(hid):
    rec = inventory.find_for_user(hid, g.user)
    if not rec:
        return err('not found', 404)
    from agent.tools import ssh
    result = ssh.test_connection(rec, inventory.secrets_for(rec))
    if result['ok']:
        inventory.touch(hid)
    return ok(result=result)


@bp.route('/api/hosts/test', methods=['POST'])
@auth.require_operator
def api_hosts_test_unsaved():
    """Test connection with the modal's form values. For a saved host (id
    given), blank secret fields fall back to the STORED secrets — mirroring the
    save semantics ("leave blank to keep") — so Test works after save/provision
    even though secrets are never echoed back into the form."""
    d = request.get_json(force=True, silent=True) or {}
    if not d.get('address'):
        return err('address required')
    host = {'address': d['address'], 'port': d.get('port', 22)}
    secrets = {'username': d.get('username', ''), 'password': d.get('password'),
               'ssh_key': d.get('ssh_key'), 'sudo_password': d.get('sudo_password')}
    if d.get('id'):
        rec = inventory.find_for_user(d['id'], g.user)
        if not rec:
            return err('not found', 404)
        stored = inventory.secrets_for(rec)
        for f in ('password', 'ssh_key', 'sudo_password'):
            if not secrets.get(f):
                secrets[f] = stored.get(f)
        if not secrets.get('username'):
            secrets['username'] = stored.get('username', '')
    cred = inventory.cred_get(d['credential_id']) if d.get('credential_id') else None
    if cred:
        kind = inventory.cred_kind(cred)
        filled = False
        if kind == 'password' and not secrets.get('password'):
            secrets['password'] = inventory.cred_password(cred['id'])
            if not secrets.get('sudo_password'):
                secrets['sudo_password'] = secrets['password']
            filled = True
        elif kind == 'ssh_key' and not secrets.get('ssh_key'):
            secrets['ssh_key'] = inventory.cred_key(cred['id'])
            filled = True
        if filled and not secrets.get('username'):
            secrets['username'] = cred.get('username') or ''
    from agent.tools import ssh
    return ok(result=ssh.test_connection(host, secrets))


# ─── change journal / rollback ────────────────────────────────────────
@bp.route('/api/hosts/<hid>/changes')
@auth.require_login
def api_changes(hid):
    if not inventory.find_for_user(hid, g.user):
        return err('not found', 404)
    return ok(changes=changes.list_for_host(hid))


@bp.route('/api/changes/<int:cid>/revert', methods=['POST'])
@auth.require_operator
def api_change_revert(cid):
    row = changes.get(cid)
    if not row or not row['reversible'] or row['reverted']:
        return err('not revertible', 400)
    rec = inventory.find_for_user(row['host_id'], g.user)
    if not rec:
        return err('host not found', 404)
    secrets = inventory.secrets_for(rec)
    from agent.tools import files, ssh
    use_sudo = bool(row['used_sudo'])
    path = row['path']
    if row['had_before']:
        before = changes.before_content(row)
        res = files.push_file(rec, secrets, path, before, use_sudo)
    else:
        # file didn't exist before this change → remove it
        res = ssh.run(rec, secrets, f"rm -f {files._q(path)}", use_sudo=use_sudo)
    if res['exit_code'] != 0:
        return err(f'revert failed: {res.get("error") or res.get("output", "")[:200]}')
    changes.mark_reverted(cid)
    audit('change:revert', path, host_id=row['host_id'], decision='approved')
    return ok()
