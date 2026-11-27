"""gunicorn settings that have to be code: graceful shutdown.

Agent runs are threads inside the single worker, so a plain restart cuts them
off mid-command. On SIGTERM (docker stop, systemctl restart, a deploy) the
worker refuses new runs and gives the ones in flight NAA_DRAIN_SECONDS to
finish before it exits. Whatever is still running after that is recorded as
interrupted on the next boot (agent.core.recover_interrupted) — a drain bounds
the damage, it does not make a restart free.

The supervisor has to allow the same grace or it will SIGKILL first: compose
needs `stop_grace_period` and systemd `TimeoutStopSec` above NAA_DRAIN_SECONDS
(the shipped docker-compose.yml and install.sh set both).
"""
import os

DRAIN_SECONDS = int(os.environ.get('NAA_DRAIN_SECONDS', '120'))

# the arbiter SIGKILLs a worker that outlives this; leave room past the drain
graceful_timeout = DRAIN_SECONDS + 15


def worker_int(worker):       # SIGINT/SIGQUIT: fast shutdown was asked for
    _stop_accepting()


def worker_abort(worker):
    _stop_accepting()


def worker_exit(server, worker):
    """Runs inside the worker after it stops serving, before the process ends."""
    try:
        from agent import core
    except Exception:  # noqa: BLE001 — never block shutdown on an import problem
        return
    core.begin_drain()
    busy = core.active_runs()
    if not busy:
        return
    server.log.info('draining: waiting up to %ss for %d agent run(s)', DRAIN_SECONDS, len(busy))
    left = core.wait_idle(DRAIN_SECONDS)
    if left:
        server.log.warning('drain timed out with %d run(s) still working; they will be '
                           'marked interrupted on the next start', len(left))
    else:
        server.log.info('drain complete')


def _stop_accepting():
    try:
        from agent import core
        core.begin_drain()
    except Exception:  # noqa: BLE001
        pass
