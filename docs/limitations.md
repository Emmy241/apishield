# Known limitations

This is a living list, updated every milestone.

## As of M1
* **The login rate limiter is in memory, per process.** It assumes the single uvicorn worker the stack runs. Restarting the API resets the counters, and multiple workers would each keep their own. Move it to PostgreSQL or Redis before scaling out.
* **The database owner can bypass the audit triggers.** The app connects as the role that owns the tables, so it could run `ALTER TABLE … DISABLE TRIGGER`. The triggers stop accidental and application-level tampering, not a compromised database account. A separate least-privilege runtime role with `INSERT`/`SELECT` only on `audit_events` is planned for M7 hardening.
* **There is no account self-service.** Password reset, password change and MFA aren't implemented. Operators create accounts with `python -m app.cli create-user`.
* **The audit trail shows actor IDs, not names,** and has no pagination beyond the latest 500 events.
* **nginx still sends `Server: nginx`.** `server_tokens off` hides the version, but removing the header itself needs a third-party module.
* **The integration suite takes about 2 minutes,** because every test user is hashed with production-strength Argon2id. This is deliberate: tests use real hashing parameters.

## Carried over from M0
* **Third-party GitHub Actions are pinned by version tag, not commit SHA.** Pin them by SHA (for example with Dependabot or `pinact`) once the repository is on GitHub.
* **Container base images are pinned by tag, not digest.**
* **ESLint is held at 9.x** because `eslint-plugin-jsx-a11y` does not yet support ESLint 10. ESLint 9 is past end of support; upgrade when the plugin does.
* **Redaction is pattern-based.** It reduces the risk of leaks but cannot guarantee that a secret in an unfamiliar format will be caught. The primary control is not logging payloads at all.
* **The target lab is intentionally insecure** and is designed only for the internal compose network.
