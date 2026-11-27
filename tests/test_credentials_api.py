"""Route-level checks for the two credential kinds."""
import inventory


def _post(client, tok, url, body):
    return client.post(url, json=body, headers={'X-CSRF-Token': tok}).get_json()


def test_api_create_password_credential(client, login):
    tok = login('admin', 'testpass123')
    j = _post(client, tok, '/api/credentials', {'name': 'api-pw', 'kind': 'password',
                                                 'username': 'svc', 'password': 'hunter2'})
    assert j['success'], j
    assert j['kind'] == 'password' and j['public_key'] == ''
    lst = client.get('/api/credentials').get_json()['credentials']
    me = [c for c in lst if c['id'] == j['id']][0]
    assert me['kind'] == 'password' and me['has_password'] and me['username'] == 'svc'
    assert 'hunter2' not in str(j) and 'hunter2' not in str(lst)
    assert inventory.cred_password(j['id']) == 'hunter2'


def test_api_password_credential_requires_user_and_password(client, login):
    tok = login('admin', 'testpass123')
    j = _post(client, tok, '/api/credentials', {'name': 'api-pw-bad', 'kind': 'password', 'username': 'x'})
    assert not j['success'] and 'password' in j['error']
    j = _post(client, tok, '/api/credentials', {'name': 'api-pw-bad', 'kind': 'password', 'password': 'x'})
    assert not j['success'] and 'username' in j['error']
    j = _post(client, tok, '/api/credentials', {'name': 'api-bad-kind', 'kind': 'totp'})
    assert not j['success'] and 'kind' in j['error']


def test_api_key_credential_still_requires_key(client, login):
    tok = login('admin', 'testpass123')
    j = _post(client, tok, '/api/credentials', {'name': 'api-key-bad'})
    assert not j['success'] and 'private key' in j['error']


def test_api_deploy_refuses_password_credential(client, login):
    tok = login('admin', 'testpass123')
    cid = inventory.cred_create('api-pw2', username='svc', kind='password', password='pw')
    hid = inventory.create({'name': 'api-h1', 'address': '10.9.9.21', 'credential_id': cid,
                            'password': 'x'})
    j = _post(client, tok, f'/api/hosts/{hid}/deploy-credential', {'credential_id': cid})
    assert not j['success'] and 'only SSH-key' in j['error']
