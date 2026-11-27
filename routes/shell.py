"""Interactive shell: bridges the browser terminal to a host PTY over SSH."""
import json
import threading
import time

from flask import request

import auth
import inventory
from agent.tools import ssh as sshtool
from routes.common import audit, log


def _same_origin(req):
    """True when a WebSocket handshake came from our own page. flask_sock does
    not check Origin, and the socket hands out a live root PTY — a cross-site
    connection from a logged-in browser would be a full host takeover."""
    origin = req.headers.get('Origin')
    if not origin:
        return True            # non-browser client (no cookie auth to steal)
    host = req.headers.get('Host', '')
    return origin.split('://', 1)[-1].lower() == host.lower()


def register(sock):
    sock.route('/api/hosts/<hid>/shell')(api_shell)


def api_shell(ws, hid):
    """Bridge the browser terminal to a real PTY on the host over SSH.
    Operator+ only; host must be in the caller's scope."""
    if not _same_origin(request):
        log.warning('rejected cross-origin shell handshake origin=%r',
                    request.headers.get('Origin'))
        ws.close()
        return
    user = auth.current_user()
    if not user or user['role'] == 'viewer':
        ws.close()
        return
    rec = inventory.find_for_user(hid, user)
    if not rec:
        ws.close()
        return
    try:
        client = sshtool.connect(rec, inventory.secrets_for(rec))
    except Exception as e:  # noqa: BLE001
        ws.send(f'\r\n\x1b[31mconnect failed: {sshtool._friendly(e)}\x1b[0m\r\n')
        ws.close()
        return
    audit('shell:open', rec['name'], host_id=hid, user=user)
    chan = client.invoke_shell(term='xterm-256color', width=120, height=32)
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            try:
                if chan.recv_ready():
                    data = chan.recv(4096)
                    if not data:
                        break
                    ws.send(data.decode(errors='replace'))
                elif chan.closed:
                    break
                else:
                    time.sleep(0.02)
            except Exception:  # noqa: BLE001
                break
        stop.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    try:
        while not stop.is_set():
            msg = ws.receive(timeout=1)
            if msg is None:
                if chan.closed or not t.is_alive():
                    break
                continue
            if msg.startswith('{') and '"resize"' in msg:
                try:
                    r = json.loads(msg)['resize']
                    chan.resize_pty(width=int(r['cols']), height=int(r['rows']))
                    continue
                except Exception:  # noqa: BLE001
                    pass
            chan.send(msg)
    except Exception:  # noqa: BLE001
        pass
    finally:
        stop.set()
        try:
            chan.close()
        except Exception:  # noqa: BLE001
            pass
        client.close()
