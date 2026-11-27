"""HTTP routes, one blueprint per area. app.py only wires them together."""
from routes import account, admin, chat, checks, credentials, hosts, jobs, knowledge, shell, sso

BLUEPRINTS = (account.bp, hosts.bp, credentials.bp, admin.bp, chat.bp,
              knowledge.bp, jobs.bp, checks.bp, sso.bp)

__all__ = ['BLUEPRINTS', 'shell']
