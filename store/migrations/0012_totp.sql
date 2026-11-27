-- Two-factor login (TOTP, RFC 6238). The app holds root-capable credentials for
-- every host it manages, so its own login was the weakest link: one password.
ALTER TABLE users ADD COLUMN totp_secret_enc    TEXT NOT NULL DEFAULT '';   -- Fernet-encrypted base32 secret
ALTER TABLE users ADD COLUMN totp_enabled       INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_last_counter  INTEGER NOT NULL DEFAULT 0; -- replay guard: last accepted time step
ALTER TABLE users ADD COLUMN recovery_json      TEXT NOT NULL DEFAULT '[]'; -- SHA-256 hashes of unused recovery codes
