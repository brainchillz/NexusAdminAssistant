"""File tools: write_remote_file, edit_remote_file, read_remote_file.

write_remote_file writes a whole file over SSH, base64-safe (no shell-quoting
hazards, which bit the agent when it used sed for config files). Supports sudo
for root-owned paths. Overwriting existing files is 'caution'.

edit_remote_file changes part of an existing file by exact string replacement.
Rewriting a whole config to change one line makes the model reproduce every
other line from memory — a dropped or "tidied" line is silent damage, and the
approval card shows a wall of text instead of the change. An edit carries only
the change, fails loudly when its anchor text isn't there, and returns a diff.
"""
import base64
import binascii
import difflib

from agent.tools import ssh


def push_file(host, secrets, path, content, use_sudo, on_output=None):
    """Base64-safe write of `content` to `path`. Reusable (tool + revert)."""
    b64 = base64.b64encode(content.encode()).decode()
    cmd = (f'printf %s {b64} | base64 -d | tee {_q(path)} > /dev/null '
           f'&& echo WROTE {len(content)} bytes')
    return ssh.run(host, secrets, cmd, on_output=on_output, use_sudo=use_sudo)


def read_file(host, secrets, path, use_sudo):
    """Read a file's current content. Returns (content, exists)."""
    res = ssh.run(host, secrets, f'cat {_q(path)} 2>/dev/null', use_sudo=use_sudo)
    if res['exit_code'] == 0:
        return res['output'], True
    return '', False


def _run(ctx, args):
    if not ctx.host:
        return {'ok': False, 'error': 'no host selected'}
    path = (args.get('path') or '').strip()
    content = args.get('content')
    if not path or content is None:
        return {'ok': False, 'error': 'path and content are required'}
    use_sudo = bool(args.get('sudo', False))
    # capture the current file for rollback (best-effort) BEFORE overwriting
    before, had_before = read_file(ctx.host, ctx.secrets, path, use_sudo)
    res = push_file(ctx.host, ctx.secrets, path, content, use_sudo, on_output=ctx.on_output)
    if res['exit_code'] == 0:
        try:
            import changes
            changes.record_file_change(ctx.host['id'], ctx.user, ctx.conversation_id,
                                       path, before, content, had_before, use_sudo)
        except Exception:  # noqa: BLE001 — journaling must never break the write
            pass
    return {'ok': res['exit_code'] == 0, 'exit_code': res['exit_code'],
            'output': res['output'][-2000:], 'error': res['error']}


def _q(s):
    return "'" + s.replace("'", "'\\''") + "'"


MAX_EDIT_BYTES = 512 * 1024


def read_exact(host, secrets, path, use_sudo):
    """Byte-exact read for editing. Returns (text, error).

    Goes through base64 because ssh.run() cleans terminal control characters out
    of command output — right for display, wrong for a file that is about to be
    written back. Refuses anything that isn't UTF-8 text.
    """
    res = ssh.run(host, secrets,
                  f'test -f {_q(path)} || {{ echo NAA_NOFILE; exit 3; }}; '
                  f'test "$(wc -c < {_q(path)})" -le {MAX_EDIT_BYTES} || {{ echo NAA_TOOBIG; exit 4; }}; '
                  f'base64 -w0 {_q(path)}', use_sudo=use_sudo)
    out = (res.get('output') or '').strip()
    if res['exit_code'] == 3 or 'NAA_NOFILE' in out:
        return None, f'{path} does not exist or is not a regular file (use write_remote_file to create it)'
    if res['exit_code'] == 4 or 'NAA_TOOBIG' in out:
        return None, f'{path} is larger than {MAX_EDIT_BYTES // 1024} KB — too big to edit this way'
    if res['exit_code'] != 0:
        return None, (res.get('error') or out[-300:] or 'could not read the file'
                      ) + ('' if use_sudo else ' — if it is root-only, retry with sudo=true')
    try:
        return base64.b64decode(out.split()[-1] if out else '', validate=True).decode('utf-8'), None
    except (binascii.Error, ValueError, IndexError):
        return None, f'{path} is not UTF-8 text — refusing to edit a binary file'


def apply_edit(text, old, new, replace_all=False):
    """Pure: return (new_text, count, error). The anchor must match exactly, and
    exactly once unless replace_all — an ambiguous edit is refused, not guessed."""
    if not old:
        return None, 0, 'old_string is empty — give the exact text to replace'
    if old == new:
        return None, 0, 'old_string and new_string are identical — nothing to change'
    n = text.count(old)
    if n == 0:
        hint = ''
        if old.strip() and old.strip() in text:
            hint = ' (the text is there with different leading/trailing whitespace — copy it exactly)'
        elif '\r\n' in text and '\r\n' not in old and old.replace('\n', '\r\n') in text:
            hint = ' (the file uses CRLF line endings — include \\r\\n in old_string)'
        return None, 0, ('old_string was not found in the file' + hint +
                         '. Read the file again and copy the text to replace exactly.')
    if n > 1 and not replace_all:
        return None, n, (f'old_string appears {n} times — include more surrounding lines so it '
                         'is unique, or set replace_all=true to change every occurrence')
    return (text.replace(old, new) if replace_all else text.replace(old, new, 1)), n, None


def make_diff(before, after, path, max_lines=120):
    lines = list(difflib.unified_diff(before.splitlines(), after.splitlines(),
                                      f'a{path}', f'b{path}', lineterm='', n=2))
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f'… ({len(lines) - max_lines} more diff lines)']
    return '\n'.join(lines)


def _edit_run(ctx, args):
    if not ctx.host:
        return {'ok': False, 'error': 'no host selected'}
    path = (args.get('path') or '').strip()
    if not path:
        return {'ok': False, 'error': 'path is required'}
    use_sudo = bool(args.get('sudo', False))
    before, e = read_exact(ctx.host, ctx.secrets, path, use_sudo)
    if e:
        return {'ok': False, 'error': e}
    after, count, e = apply_edit(before, args.get('old_string') or '', args.get('new_string') or '',
                                 bool(args.get('replace_all')))
    if e:
        return {'ok': False, 'error': e}
    diff = make_diff(before, after, path)
    if ctx.on_output:
        ctx.on_output(diff + '\n')
    # tee into the existing file keeps its owner and mode
    res = push_file(ctx.host, ctx.secrets, path, after, use_sudo)
    if res['exit_code'] != 0:
        return {'ok': False, 'exit_code': res['exit_code'],
                'error': res['error'] or res['output'][-300:] or 'write failed'}
    try:
        import changes
        changes.record_file_change(ctx.host['id'], ctx.user, ctx.conversation_id,
                                   path, before, after, True, use_sudo)
    except Exception:  # noqa: BLE001 — journaling must never break the write
        pass
    return {'ok': True, 'exit_code': 0, 'path': path, 'replacements': count, 'diff': diff}


def _read_run(ctx, args):
    if not ctx.host:
        return {'ok': False, 'error': 'no host selected'}
    path = (args.get('path') or '').strip()
    if not path:
        return {'ok': False, 'error': 'path is required'}
    limit = min(int(args.get('max_bytes', 20000)), 200000)
    client = None
    try:
        client = ssh.connect(ctx.host, ctx.secrets)
        sftp = client.open_sftp()
        st = sftp.stat(path)
        with sftp.open(path, 'r') as f:
            data = f.read(limit + 1)
        text = data.decode(errors='replace') if isinstance(data, bytes) else data
        truncated = len(text) > limit or st.st_size > limit
        return {'ok': True, 'path': path, 'size': st.st_size,
                'truncated': truncated, 'content': text[:limit]}
    except IOError as e:
        # Root-only file. No SILENT escalation: sudo must be asked for
        # explicitly so it shows on the tool card and in the audit trail.
        if not bool(args.get('sudo')):
            return {'ok': False, 'error':
                    f'cannot read {path}: {e} — if it is root-only, retry with sudo=true'}
        res = ssh.run(ctx.host, ctx.secrets, f'cat {_q(path)}', use_sudo=True)
        if res['exit_code'] == 0:
            return {'ok': True, 'path': path, 'content': res['output'][:limit], 'truncated': False}
        return {'ok': False, 'error': f'cannot read {path}: {e}'}
    finally:
        if client:
            client.close()


def register_all(register, Tool):
    register(Tool(
        name='write_remote_file', needs_host=True, risk_hint='caution',
        description='Write a text file to an exact path on the selected host (creates '
                    'or overwrites). Base64-safe — prefer this over sed/echo for config '
                    'files. Set sudo=true for root-owned paths.',
        parameters={'type': 'object', 'properties': {
            'path': {'type': 'string', 'description': 'absolute path on the host'},
            'content': {'type': 'string'},
            'sudo': {'type': 'boolean'},
            'intent': {'type': 'string', 'enum': ['safe', 'caution', 'risky', 'critical']},
            'host': {'type': 'string', 'description': 'optional: target a different host by name instead of the selected one'},},
            'required': ['path', 'content']},
        run=_run))
    register(Tool(
        name='edit_remote_file', needs_host=True, risk_hint='caution',
        description='Change part of an existing text file on the selected host by exact '
                    'string replacement, and get the diff back. Use this instead of '
                    'write_remote_file whenever the file already exists and you are changing '
                    'some of it (one setting, one block): only the change travels, so the '
                    'rest of the file cannot be altered by accident. old_string must match '
                    'the file exactly (whitespace included) and be unique unless '
                    'replace_all=true — read the file first and copy the text. Set '
                    'sudo=true for root-owned paths.',
        parameters={'type': 'object', 'properties': {
            'path': {'type': 'string', 'description': 'absolute path on the host'},
            'old_string': {'type': 'string', 'description': 'exact text currently in the file'},
            'new_string': {'type': 'string', 'description': 'text to put in its place (may be empty to delete)'},
            'replace_all': {'type': 'boolean', 'description': 'replace every occurrence. Default false.'},
            'sudo': {'type': 'boolean'},
            'intent': {'type': 'string', 'enum': ['safe', 'caution', 'risky', 'critical']},
            'host': {'type': 'string', 'description': 'optional: target a different host by name instead of the selected one'},},
            'required': ['path', 'old_string', 'new_string']},
        run=_edit_run))
    register(Tool(
        name='read_remote_file', needs_host=True, risk_hint='safe',
        description='Read a file from the selected host over SFTP and return its text. '
                    'For root-only files set sudo=true explicitly. Use to inspect '
                    'configs and logs cleanly.',
        parameters={'type': 'object', 'properties': {
            'path': {'type': 'string', 'description': 'absolute path on the host'},
            'max_bytes': {'type': 'integer', 'description': 'cap (default 20000)'},
            'sudo': {'type': 'boolean', 'description': 'read as root (root-only files). Default false.'},
            'host': {'type': 'string', 'description': 'optional: target a different host by name instead of the selected one'},},
            'required': ['path']},
        run=_read_run))
