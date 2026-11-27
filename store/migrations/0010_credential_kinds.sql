-- Shared credentials grow a second kind. `kind` is 'ssh_key' (the original:
-- username + private key, public half derived) or 'password' (username +
-- password, Fernet ciphertext in password_enc). Existing rows are all keys.
-- Sudo on a host falls back to a password credential's password when the host
-- has no sudo password of its own (on Linux the login password IS the sudo
-- password), so one shared login can cover the whole fleet.

ALTER TABLE credentials ADD COLUMN kind TEXT NOT NULL DEFAULT 'ssh_key';
ALTER TABLE credentials ADD COLUMN password_enc TEXT DEFAULT '';
