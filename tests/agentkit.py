"""Harness for end-to-end agent-loop tests with a scripted model.

The real loop (`agent.core`), the real policy gate, the real tools and the real
database run; only the two things CI cannot have are replaced:

  * the LLM — a script of turns, each either a reply dict or a function of the
    messages the model was sent (so a test can assert on what the model saw);
  * the SSH transport — `ssh.run` is replaced by a recorder that returns canned
    output, so every command that would have reached a host is captured.

That is enough to pin the behaviour that matters and that a prompt, policy or
loop change can silently break: what runs without asking, what stops for
approval, what an approval actually authorises, and what the model is shown.
"""
import secrets as _secrets
from datetime import datetime, timezone

import inventory
from agent import core, llm
from agent.tools import ssh
from store import db


def _now():
    return datetime.now(timezone.utc).isoformat()


def call(name, _id=None, **args):
    """A tool call as the model would emit it."""
    return {'id': _id or 'c' + _secrets.token_hex(3), 'name': name, 'arguments': args}


def turn(text='', *calls, usage=None):
    """One model turn: optional text plus tool calls."""
    return {'content': text, 'tool_calls': list(calls),
            'usage': usage or {'input': 100, 'output': 10}}


class Scenario:
    """One conversation: a host, a user, a scripted model, a fake host shell."""

    def __init__(self, monkeypatch, autonomy='default', host_name=None, tags=None, user=None):
        self.name = host_name or 'h-' + _secrets.token_hex(3)
        self.host_id = inventory.create({
            'name': self.name, 'address': '10.9.9.9', 'port': 22, 'conn_type': 'ssh',
            'username': 'ops', 'password': 'pw', 'tags': tags or [], 'autonomy_level': autonomy})
        self.host = inventory.get_raw(self.host_id)
        self.user = user or dict(db.query_one("SELECT * FROM users WHERE role='admin' LIMIT 1"))
        self.commands = []          # every command that reached the fake host
        self.outputs = {}           # substring -> output (or (exit_code, output))
        self.model_saw = []         # messages passed to the model, per turn
        self.script = []
        self.events = []
        self.approvals = []         # confirm/plan requests raised, in order
        self.cid = _secrets.token_hex(8)
        db.execute('INSERT INTO conversations(id, host_id, user_id, title, created_at, updated_at)'
                   ' VALUES(?,?,?,?,?,?)',
                   (self.cid, self.host_id, self.user['id'], 'scenario', _now(), _now()))
        monkeypatch.setattr(llm, 'chat', self._chat)
        monkeypatch.setattr(ssh, 'run', self._ssh_run)
        monkeypatch.setattr(core, 'CONFIRM_TIMEOUT', 5)

    # ── fakes ────────────────────────────────────────────────────────
    def _chat(self, messages, tools=None, on_text=None, stream=True):
        self.model_saw.append([dict(m) for m in messages])
        if not self.script:
            return turn('done')
        step = self.script.pop(0)
        return step(messages) if callable(step) else step

    def _ssh_run(self, host, secrets, command, on_output=None, timeout=120, use_sudo=False):
        self.commands.append({'host': host.get('name'), 'command': command, 'sudo': use_sudo})
        for needle, out in self.outputs.items():
            if needle in command:
                code, text = out if isinstance(out, tuple) else (0, out)
                if on_output:
                    on_output(text)
                return {'exit_code': code, 'output': text, 'error': ''}
        return {'exit_code': 0, 'output': '', 'error': ''}

    # ── driving ──────────────────────────────────────────────────────
    def say(self, text):
        db.execute('INSERT INTO messages(conversation_id, role, content, created_at) VALUES(?,?,?,?)',
                   (self.cid, 'user', text, _now()))

    def run(self, script, decide=None, user_text='please do the thing'):
        """Run one user turn to completion. `decide(event)` answers each approval
        request: return 'approve' / 'deny' / 'approve_session', or a
        (decision, edited_command) tuple. Default: deny everything."""
        self.script = list(script)
        self.say(user_text)
        run = core.start({'id': self.cid, 'host_id': self.host_id}, self.host,
                         inventory.secrets_for(self.host), self.user)
        self.last_run = run
        while True:
            ev = run.q.get(timeout=20)
            self.events.append(ev)
            if ev['type'] in ('confirm_request', 'plan_request'):
                self.approvals.append(ev)
                answer = decide(ev) if decide else 'deny'
                decision, edited = answer if isinstance(answer, tuple) else (answer, None)
                assert core.confirm(run.id, ev['call_id'], decision, command=edited, user=self.user)
            if ev['type'] == 'done':
                break
        core.cleanup(run.id)
        return self

    # ── assertions ───────────────────────────────────────────────────
    def ran(self, needle):
        return any(needle in c['command'] for c in self.commands)

    def of(self, etype):
        return [e for e in self.events if e['type'] == etype]

    def tool_results(self):
        return [e for e in self.events if e['type'] == 'tool_result']

    def audit(self):
        return db.query('SELECT action, detail, decision FROM audit WHERE host_id=? ORDER BY id',
                        (self.host_id,))

    def run_row(self):
        return db.query_one('SELECT * FROM runs WHERE id=?', (self.last_run.id,))

    def last_model_input(self):
        return '\n'.join(str(m.get('content') or '') for m in self.model_saw[-1])
