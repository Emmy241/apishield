# ADR-004: Separate owner and runtime database roles

Status: Accepted (M7). Date: 2026-11-28.

## Context
Since M1 the audit trail has been append-only, enforced by triggers that reject `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events`. Until M7, though, the API connected as the role that **owns** the tables. An owner can run `ALTER TABLE audit_events DISABLE TRIGGER ALL` and then rewrite history, so the protection only held as long as the API itself was never compromised.

## Decision
* **The owner** (`POSTGRES_USER`) is used only by the one-shot `migrate` service. It runs `alembic upgrade head` followed by `python -m app.cli provision-app-role`.
* **The runtime role** (`APISHIELD_APP_DB_USER`, default `apishield_app`) is the API's only database identity:
  * attributes: `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`;
  * `SELECT, INSERT, UPDATE, DELETE` on application tables;
  * `SELECT, INSERT` only on `audit_events`, and `SELECT` only on `alembic_version`;
  * no `CREATE` on the schema, and ownership of nothing, so it can't `ALTER`, `DROP` or disable triggers.
* **Re-running provisioning:** it's idempotent and runs after every migration, so grants always cover the current schema. Running it with a new `APISHIELD_APP_DB_PASSWORD` rotates the password.
* **No owner credentials in the API:** the API container receives a blank `POSTGRES_PASSWORD`, so the owner password never reaches it.

## Consequences
* Audit tampering now needs owner credentials, which aren't present in the running application. Tests confirm that `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER … DISABLE TRIGGER`, `DROP TRIGGER`, `DROP TABLE`, `CREATE TABLE`, writing `alembic_version` and self-escalation are all refused for the runtime role (`test_db_roles.py`). CI repeats the core check against the live stack.
* There is one more secret to manage (`APISHIELD_APP_DB_PASSWORD`).
* CLI commands run through the `api` service (`create-user`, `seed-demo`) use the runtime role and work within its grants. `provision-app-role` must run with the owner URL, which the `migrate` service provides.
