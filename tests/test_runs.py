"""Run persistence, graceful drain, interrupted-run recovery, token usage."""
import io
import json
import time

from requests.models import Response
from urllib3 import HTTPResponse

from agent import core, llm
from agentkit import Scenario, call, turn
from store import db


def _sse(events):
    body = ''.join('data: ' + (e if isinstance(e, str) else json.dumps(e)) + '\n\n' for e in events).encode()
    r = Response()
    r.status_code = 200
    r.raw = HTTPResponse(body=io.BytesIO(body), preload_content=False)
    return r


# ── token usage ───────────────────────────────────────────────────────
def test_openai_stream_reports_usage_from_the_final_chunk(monkeypatch):
    sent = {}

    def post(url, **k):
        sent.update(k['json'])
        return _sse([{'choices': [{'delta': {'content': 'hi'}}]},
                     {'choices': [], 'usage': {'prompt_tokens': 812, 'completion_tokens': 9}},
                     '[DONE]'])
    monkeypatch.setattr(llm.requests, 'post', post)
    monkeypatch.setattr(llm, '_cfg', lambda: {'provider': 'vllm', 'base_url': 'http://u1/v1', 'model': 'm',
                                              'temperature': 0, 'max_tokens': 10, 'timeout': 5})
    out = llm.chat([{'role': 'user', 'content': 'x'}])
    assert out['content'] == 'hi' and out['usage'] == {'input': 812, 'output': 9}
    assert sent['stream_options'] == {'include_usage': True}


def test_server_that_rejects_stream_options_is_retried_without_and_remembered(monkeypatch):
    calls = []

    def post(url, **k):
        calls.append('stream_options' in k['json'])
        if 'stream_options' in k['json']:
            r = Response()
            r.status_code = 400
            r._content = b'{"error":"unknown field stream_options"}'
            r._content_consumed = True
            return r
        return _sse([{'choices': [{'delta': {'content': 'ok'}}]}, '[DONE]'])
    monkeypatch.setattr(llm.requests, 'post', post)
    monkeypatch.setattr(llm, '_cfg', lambda: {'provider': 'ollama', 'base_url': 'http://old-server/v1',
                                              'model': 'm', 'temperature': 0, 'max_tokens': 10, 'timeout': 5})
    out = llm.chat([{'role': 'user', 'content': 'x'}])
    assert out['content'] == 'ok' and out['usage'] == {'input': 0, 'output': 0}
    llm.chat([{'role': 'user', 'content': 'x'}])
    assert calls == [True, False, False], 'second call should skip the option it knows is rejected'


def test_anthropic_stream_usage_spans_message_start_and_delta(monkeypatch):
    monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: _sse([
        {'type': 'message_start', 'message': {'usage': {'input_tokens': 500, 'cache_read_input_tokens': 1500,
                                                        'output_tokens': 1}}},
        {'type': 'content_block_delta', 'delta': {'type': 'text_delta', 'text': 'hello'}},
        {'type': 'message_delta', 'usage': {'output_tokens': 42}}]))
    out = llm._anthropic_stream({}, {}, None, 5)
    assert out['content'] == 'hello' and out['usage'] == {'input': 2000, 'output': 42}


def test_conversation_api_reports_usage(client, login, monkeypatch):
    s = Scenario(monkeypatch)
    s.run([turn('', call('ssh_exec', command='uptime', intent='safe'), usage={'input': 300, 'output': 5}),
           turn('up', usage={'input': 350, 'output': 7})])
    login('admin', 'testpass123')
    j = client.get(f'/api/conversations/{s.cid}').get_json()
    assert j['usage'] == {'tokens_in': 650, 'tokens_out': 12, 'runs': 1}
    assert [e for e in s.of('usage')][-1] == {'type': 'usage', 'tokens_in': 650, 'tokens_out': 12}


# ── drain ─────────────────────────────────────────────────────────────
def test_draining_refuses_new_runs_and_send_says_so(client, login, monkeypatch):
    s = Scenario(monkeypatch)
    h = {'X-CSRF-Token': login('admin', 'testpass123')}
    try:
        assert client.post('/api/admin/drain', json={'on': True}, headers=h).get_json()['draining']
        r = client.post('/api/agent/send', json={'conversation_id': s.cid, 'message': 'hi'}, headers=h)
        assert r.status_code == 503 and 'restarting' in r.get_json()['error']
        assert not db.query("SELECT 1 FROM runs WHERE conversation_id=?", (s.cid,))
    finally:
        client.post('/api/admin/drain', json={'on': False}, headers=h)
    assert not core.is_draining()


def test_drain_routes_are_admin_only(client, login, make_user):
    rec, pw = make_user('drain-op', role='operator')
    h = {'X-CSRF-Token': login(rec['username'], pw)}
    assert client.get('/api/admin/runs').status_code == 403
    assert client.post('/api/admin/drain', json={'on': True}, headers=h).status_code == 403
    assert not core.is_draining()


def test_wait_idle_waits_for_working_runs_but_not_for_ones_parked_on_a_human(monkeypatch):
    s = Scenario(monkeypatch)
    release = []

    def slow(messages):
        while not release:
            time.sleep(0.02)
        return turn('finished')
    s.script = [slow]
    s.say('go')
    run = core.start({'id': s.cid, 'host_id': s.host_id}, s.host, {}, s.user)
    assert [r['id'] for r in core.active_runs()] == [run.id]
    assert core.wait_idle(0.3, poll=0.05), 'a working run should still be reported after the timeout'
    release.append(1)
    assert core.wait_idle(5, poll=0.05) == []
    core.cleanup(run.id)

    # parked on an approval: nobody can answer it during shutdown, so don't wait
    s2 = Scenario(monkeypatch)
    s2.script = [turn('', call('ssh_exec', command='reboot', sudo=True, intent='critical')), turn('ok')]
    s2.say('reboot it')
    run2 = core.start({'id': s2.cid, 'host_id': s2.host_id}, s2.host, {}, s2.user)
    deadline = time.time() + 5
    while not any(r['waiting_for_approval'] for r in core.active_runs()) and time.time() < deadline:
        time.sleep(0.02)
    t0 = time.time()
    assert core.wait_idle(10, poll=0.05) == [] and time.time() - t0 < 2
    core.stop(run2.id)
    while not run2.finished:
        time.sleep(0.02)
    core.cleanup(run2.id)


def test_restart_endpoints_refuse_while_a_run_is_active(client, login, monkeypatch):
    import config
    monkeypatch.setattr(config, 'TLS', True)
    monkeypatch.setattr(core, 'active_runs', lambda: [{'host': 'web1', 'user': 'a', 'kind': 'chat'}])
    h = {'X-CSRF-Token': login('admin', 'testpass123')}
    r = client.post('/api/tls/apply', json={}, headers=h)
    assert r.status_code == 409 and 'web1' in r.get_json()['error']


# ── recovery ──────────────────────────────────────────────────────────
def test_interrupted_run_is_marked_and_explained_in_the_conversation(monkeypatch):
    s = Scenario(monkeypatch)
    s.run([turn('', call('ssh_exec', command='apt-get install -y nginx', sudo=True, intent='caution')),
           turn('installed')], decide=lambda ev: 'approve')
    # simulate the process dying mid-run: the row is left `running`
    db.execute("UPDATE runs SET status='running', finished_at='' WHERE id=?", (s.last_run.id,))
    assert core.recover_interrupted() >= 1
    assert s.run_row()['status'] == 'interrupted'
    note = db.query("SELECT role, content FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT 1",
                    (s.cid,))[0]
    assert note['role'] == 'assistant' and 'interrupted' in note['content']
    assert 'apt-get install -y nginx' in note['content'], 'the note should say what had been done'
    assert core.recover_interrupted() == 0, 'recovery must be idempotent'
    # the note is ordinary history, so the model sees it on the next turn
    s.run([turn('Checking state first.')], user_text='continue')
    assert 'interrupted' in s.last_model_input()


def test_recovery_survives_a_deleted_conversation(monkeypatch):
    s = Scenario(monkeypatch)
    s.run([turn('hi')])
    db.execute("UPDATE runs SET status='running' WHERE id=?", (s.last_run.id,))
    db.execute('DELETE FROM conversations WHERE id=?', (s.cid,))     # cascades the run row too
    core.recover_interrupted()                                         # must not raise
