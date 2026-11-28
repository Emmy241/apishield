# Operator guide

This guide is for the person who installs and runs APIShield. It covers setup, configuration, accounts, running scans safely, maintenance and troubleshooting.

## 1. Install and start

You need Docker with Compose v2. For local development you also need `uv` and `pnpm`; see the README.

```bash
./scripts/demo.sh                 # clean clone -> running stack + demo data
# or manually:
cp .env.example .env              # then fill every empty value (see section 2)
docker compose up -d --build
curl http://127.0.0.1:8080/api/readyz
```

Only the `web` container publishes a port, bound to `127.0.0.1`. The `target-lab` container sits on an internal network that has no internet access.

## 2. Configuration (`.env`)

| Variable | Required | Purpose |
|---|---|---|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | yes | Database **owner**. Used only by the `migrate` service. |
| `APISHIELD_APP_DB_USER` / `APISHIELD_APP_DB_PASSWORD` | yes | Least-privilege role the API connects as (ADR-004). |
| `APISHIELD_SECRET_KEY` | yes | 32+ random characters. Used for CSRF tokens and for encrypting test-identity secrets. |
| `TARGET_LAB_PASSWORD` | yes | Password of the synthetic lab users. Also used by `seed-demo`. |
| `APISHIELD_TARGET_HOST_ALLOWLIST` | no (`target-lab`) | Comma-separated **hostnames** that may receive scan traffic. Never IPs or wildcards. |
| `APISHIELD_ALLOWED_ORIGINS` | no (127.0.0.1/localhost on 8080 and 5173) | Browser origins allowed to make state-changing requests. Must match how users open the UI. |
| `APISHIELD_APP_ENV` | no (`development`) | `production` additionally requires secure cookies, `https://` origins and non-DEBUG logging. It also hides `/api/docs`. |
| `APISHIELD_SESSION_COOKIE_SECURE` | no (`true`) | Must be `false` for plain-HTTP localhost. |
| `APISHIELD_SCAN_MAX_REQUEST_BUDGET` / `..._DEFAULT_...` | no (500 / 100) | Hard ceiling and default request budget per scan. |
| `APISHIELD_SCAN_MAX_CONCURRENCY` / `APISHIELD_SCAN_RUN_TIMEOUT_SECONDS` | no (4 / 300) | Parallel requests per scan, and the scan time limit. |
| `APISHIELD_MAX_SPEC_BYTES` | no (2,000,000) | OpenAPI upload cap. nginx caps uploads at 3 MB. |

Invalid configuration stops startup. The error names the variable but never prints its value.

## 3. Accounts

There is no self-signup. Create accounts with the CLI. The password is prompted for, or read from `APISHIELD_NEW_USER_PASSWORD` for automation, and is never taken as a command-line argument.

```bash
docker compose run --rm api python -m app.cli create-user --email you@example.local --name "You"
docker compose run --rm api python -m app.cli seed-demo    # synthetic demo data; idempotent
```

Anyone can create projects. Project owners then add members as owner, analyst or viewer:

| Action | Viewer | Analyst | Owner |
|---|---|---|---|
| Read projects, definitions, environments, results, findings, reports | ✓ | ✓ | ✓ |
| Import definitions, start/cancel scans, run connection checks | | ✓ | ✓ |
| Register environments, manage test identities and members, read the audit trail | | | ✓ |

## 4. Running scans safely

1. **Allowlist the target.** Add its hostname to `APISHIELD_TARGET_HOST_ALLOWLIST` and restart. Only scan systems you're authorised to test.
2. **Register the environment.** Registration requires an owner, an allowlisted host and an explicit authorisation confirmation, which is recorded with the user's name and the time. Set a **login path** if scans should sign in as test identities.
3. **Add test identities.** Use **synthetic** accounts on the target. BOLA needs two identities with the same role; the role-boundary check needs one admin-type identity and one regular identity.
4. **Start the scan.** Choose a request budget and a profile, then type the host to confirm.
   * **Baseline** is read-only: `GET` requests only.
   * **Extended** also changes a test identity's own role (and restores it), and sends up to 20 failed logins for a made-up username. Use it only where that is acceptable.
5. **Read coverage before findings.** Skipped tests were **not tested**. A run that stopped early says so.

What APIShield will never do:
* contact `servers` URLs from imported documents;
* follow redirects;
* connect to loopback, link-local or metadata addresses, even when an allowlisted name resolves to one;
* use proxy settings from the environment.

## 5. Reports and comparison

Each finished run offers Markdown and JSON reports, generated from stored records when you download them. To compare runs, open the newer run and pick an earlier one. A finding counts as "Resolved" only if the newer run actually re-tested it and the test passed.

## 6. Maintenance

* **Upgrades:** run `git pull && docker compose up -d --build`. The `migrate` service applies migrations, then re-provisions the runtime role's grants.
* **Backups:** `docker compose exec db pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" > backup.sql`. Store backups securely: they contain encrypted identity secrets and redacted evidence.
* **Rotating the runtime DB password:** change `APISHIELD_APP_DB_PASSWORD`, then run `docker compose up -d` to re-run `migrate` and recreate `api`.
* **Rotating `APISHIELD_SECRET_KEY`:** this signs everyone out, and stored test-identity secrets become undecryptable. Re-enter the identities afterwards.
* **Audit trail:** it's append-only. The API's database role can only insert and read `audit_events`.

## 7. Troubleshooting

| Symptom | Likely cause |
|---|---|
| `readyz` returns 503 | Database unreachable, or `migrate` failed: run `docker compose logs migrate` |
| Sign-in returns 403 "Origin not allowed" | The URL in the browser doesn't match `APISHIELD_ALLOWED_ORIGINS` |
| Can't register an environment | The host isn't on the allowlist (the UI shows the current list under Settings) |
| Connection check reports "Blocked: address_blocked" | The allowlisted name resolves to a loopback, link-local or metadata address. This is intended. |
| BOLA or ROLE results are skipped | The environment needs a login path and suitable test identities (see the skip reason) |
| Login rate limit hit | 5 failed attempts per minute per account and IP. Wait 60 seconds. |
