"""edit_remote_file: exact-match replacement that refuses to guess."""
from agent import policy
from agent import tools as toolkit
from agent.tools import files

CONF = 'Port 22\nPermitRootLogin yes\n#PasswordAuthentication yes\nPermitRootLogin yes # dup\n'


def test_unique_anchor_is_replaced_and_the_rest_is_untouched():
    out, n, err = files.apply_edit(CONF, '#PasswordAuthentication yes', 'PasswordAuthentication no')
    assert err is None and n == 1
    assert out == CONF.replace('#PasswordAuthentication yes', 'PasswordAuthentication no')


def test_ambiguous_anchor_is_refused_not_guessed():
    out, n, err = files.apply_edit(CONF, 'PermitRootLogin yes', 'PermitRootLogin no')
    assert out is None and n == 2 and 'appears 2 times' in err


def test_replace_all_changes_every_occurrence():
    out, n, err = files.apply_edit(CONF, 'PermitRootLogin yes', 'PermitRootLogin no', replace_all=True)
    assert err is None and n == 2 and 'PermitRootLogin yes' not in out


def test_missing_anchor_fails_and_says_why():
    out, _, err = files.apply_edit(CONF, 'Port 2222', 'Port 22')
    assert out is None and 'not found' in err
    _, _, err = files.apply_edit('a\n  indented line\n', 'indented line  ', 'x')
    assert 'whitespace' in err
    _, _, err = files.apply_edit('a\r\nb\r\n', 'a\nb', 'x')
    assert 'CRLF' in err


def test_empty_and_noop_edits_are_rejected():
    assert files.apply_edit(CONF, '', 'x')[2]
    assert files.apply_edit(CONF, 'Port 22', 'Port 22')[2]


def test_trailing_newline_and_unicode_survive():
    text = 'motd = "héllo → wörld"\n'
    out, _, err = files.apply_edit(text, 'héllo', 'goodbye')
    assert err is None and out == 'motd = "goodbye → wörld"\n'


def test_diff_shows_only_the_change():
    out, _, _ = files.apply_edit(CONF, 'Port 22', 'Port 2222')
    diff = files.make_diff(CONF, out, '/etc/ssh/sshd_config')
    assert '-Port 22' in diff and '+Port 2222' in diff
    assert '+PermitRootLogin' not in diff


def test_edit_is_classified_by_path_like_a_write():
    assert policy.classify('edit_remote_file', {'path': '/etc/sudoers'}, base_risk='caution') == 'critical'
    assert policy.classify('edit_remote_file', {'path': '/srv/app/app.conf'}, base_risk='caution') == 'caution'
    # the model cannot declare a critical-path edit safe
    assert policy.classify('edit_remote_file', {'path': '/etc/shadow'}, 'safe', 'caution') == 'critical'


def test_tool_is_registered_and_host_targetable():
    from agent import core
    assert toolkit.get('edit_remote_file') is not None
    assert 'edit_remote_file' in core._HOST_TARGETABLE


def _fake_host(monkeypatch, content=None, exit_code=0, marker=''):
    import base64
    def run(host, secrets, command, on_output=None, timeout=120, use_sudo=False):
        if marker:
            return {'exit_code': exit_code, 'output': marker + '\n', 'error': ''}
        return {'exit_code': 0, 'output': base64.b64encode(content).decode(), 'error': ''}
    monkeypatch.setattr(files.ssh, 'run', run)


def test_read_exact_round_trips_bytes_the_terminal_cleaner_would_eat(monkeypatch):
    raw = 'line one\r\n\tTabbed\x1b[0m line\n'.encode()
    _fake_host(monkeypatch, raw)
    text, err = files.read_exact({}, {}, '/etc/x', False)
    assert err is None and text.encode() == raw


def test_read_exact_refuses_binary_missing_and_oversized(monkeypatch):
    _fake_host(monkeypatch, b'\xff\xfe\x00binary')
    assert 'not UTF-8' in files.read_exact({}, {}, '/bin/ls', False)[1]
    _fake_host(monkeypatch, marker='NAA_NOFILE', exit_code=3)
    assert 'does not exist' in files.read_exact({}, {}, '/nope', False)[1]
    _fake_host(monkeypatch, marker='NAA_TOOBIG', exit_code=4)
    assert 'too big' in files.read_exact({}, {}, '/var/log/big', False)[1]


def test_failed_edit_never_writes(monkeypatch):
    wrote = []
    monkeypatch.setattr(files, 'read_exact', lambda *a: (CONF, None))
    monkeypatch.setattr(files, 'push_file', lambda *a, **k: wrote.append(a) or {'exit_code': 0})
    ctx = toolkit.ToolContext(host={'id': 'h', 'name': 'h'}, secrets={})
    res = files._edit_run(ctx, {'path': '/etc/ssh/sshd_config', 'old_string': 'Port 9', 'new_string': 'x'})
    assert not res['ok'] and not wrote
