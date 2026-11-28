# Known limitations

This is a living list, updated every milestone.

## As of M7 (release)
* **Application base images are pinned by tag, not digest.** Builds also apply OS security updates, so they aren't byte-for-byte reproducible. CI tool images *are* pinned by digest.
* **Schemathesis checks for server errors only,** and can't reach deeper states it can't create IDs for (it reports "missing test data" for those operations). Authorization is covered by the dedicated matrix instead.
* **The Playwright smoke test covers one end-to-end journey in Chromium.** It isn't a cross-browser or visual-regression suite.
* **nginx still sends `Server: nginx`** (without a version).

## As of M6
* **Reports are generated on demand from current records.** If a definition's title or an environment's label changes later, a newly generated report shows the new value. Reports aren't stored or signed.
* **Comparison matches findings by fingerprint** (`check|method|path`), not by response content. A finding that changes character on the same operation counts as persisting.
* **Comparing runs against different environments shows differences between targets,** not change over time. The comparison warns when this applies.
* **There is no PDF export, scheduling or e-mail delivery.**

## As of M5
* **ROLE-001 finds administrative operations by path segment or tag** (`admin`, `internal`, `management`, ...). An admin-only operation without such markers isn't tested. A privileged identity must be able to call the operation, otherwise the result is inconclusive.
* **Privileged roles are recognised by label** (`admin`, `administrator`, `superuser`, `root`, `staff`, `owner`). Other role names count as regular.
* **DATA-001 inspects only JSON bodies of parameter-free `GET` operations.** Detection uses key names plus value formats (bcrypt/argon2, JWT, AWS key IDs, private keys, Luhn-valid card numbers, US SSN format). Expect false negatives, and medium-confidence key-only matches.
* **MASS-001 only tests "self" resources** (`/me`, `/self`, `/profile`, `/account`) that have a matching `GET`. It tries a fixed list of privileged attributes. Changes are restored, but a failed restore needs manual cleanup; the finding says so.
* **RATE-001 is an observation.** "No throttling within 20 attempts" doesn't prove there's no limit, and a pass at a given count doesn't prove the limit is adequate.
* **The extended profile changes state on the target.** Use it only on targets where the test identities' own data may be modified.

## As of M4
* **The baseline profile sends only `GET`/`HEAD` requests** (the extended profile adds MASS-001 and RATE-001; see M5).
* **APS-AUTH-001 only tests operations without path parameters or required query/header parameters.** Others are skipped with that reason.
* **APS-BOLA-001 needs two identities with the same role, a login path, and a `GET` collection endpoint** (e.g. `/orders` for `/orders/{order_id}`) to discover object IDs. Collections must return a JSON list or `{"items": [...]}`.
* **Login is fixed to a JSON body `{"username", "password"}`** with the token read from a configurable field. Other schemes (OAuth flows, cookies, API keys) aren't supported yet.
* **There is one scan worker per API process,** so scans run one at a time. Cancellation takes effect within about 0.5 s, at the next request.
* **`requests_used` counts attempts that passed the budget gate.** That includes a request then refused by the egress policy, which never left the API.
* **Findings aren't de-duplicated across runs yet.** Run-to-run comparison by `fingerprint` arrives in M6.

## As of M3
* **Rotating `APISHIELD_SECRET_KEY` makes stored test-identity secrets undecryptable.** They must be re-entered. There is no key-versioning or re-encryption tool yet.
* **Test identities can't be edited.** To change a password, delete the identity and add it again.
* **Environments can't be deleted or edited yet.** The same dry-run and confirmation requirement applies as for definitions.
* **The connectivity check is a single `GET` of the base URL.** Any HTTP response counts as reachable (the lab's base path returns 404), so it proves connectivity, not that the target is healthy.
* **The egress client connects to the first validated address only.** There is no failover across multiple DNS answers.
* **All three lab users share `TARGET_LAB_PASSWORD`.** The lab is synthetic and internal-only, and its state resets when it restarts.

## As of M2
* **Validation is structural, not full JSON-Schema validation of the OpenAPI specification.** The importer checks what the inventory depends on: version, info, paths, operations and the security shape. A document can pass and still contain errors that a full validator would report. `openapi-spec-validator` was deliberately not used, because its reference resolution can fetch remote URLs (see T2).
* **Duplicate keys in YAML or JSON are accepted silently;** the last value wins, as in the standard parsers.
* **Imported documents can't be deleted or replaced yet.** Re-importing changed content creates a new definition, and identical content is rejected as a duplicate. Deletion needs the dry-run and confirmation flow from the shared standard and is deferred.
* **Callbacks, webhooks and `x-` extensions are ignored** by the inventory.
* **The parsed document is stored in PostgreSQL** (≤ 2 MB per import), so very large or numerous imports grow the database.

## As of M1
* **The login rate limiter is in memory, per process.** It assumes the single uvicorn worker the stack runs. Restarting the API resets the counters, and multiple workers would each keep their own. Move it to PostgreSQL or Redis before scaling out.
* ~~The database owner can bypass the audit triggers.~~ Resolved in M7: the API now uses a least-privilege role (ADR-004). Someone holding the *owner* credentials can still alter history; protect those credentials and back up the audit table.
* **There is no account self-service.** Password reset, password change and MFA aren't implemented. Operators create accounts with `python -m app.cli create-user`.
* **The audit trail shows actor IDs, not names,** and has no pagination beyond the latest 500 events.
* **nginx still sends `Server: nginx`.** `server_tokens off` hides the version, but removing the header itself needs a third-party module.
* **The integration suite takes about 2 minutes,** because every test user is hashed with production-strength Argon2id. This is deliberate: tests use real hashing parameters.

* **Image builds aren't byte-for-byte reproducible.** Runtime stages run `apt-get upgrade` or `apk upgrade` so that distro security fixes published after the base image are applied. Two builds on different days can therefore contain different package versions. The Trivy gate in CI checks whichever result is built.
* **The web image uses nginx mainline (1.31.x), not stable.** As of 2026-11-28, the stable 1.30.6 image carried 6 fixed HIGH/CRITICAL CVEs (HTTP/2, HTTP/3, mail, resolver, TLS). None is reachable in this config, but they fail the Trivy gate, and no fixed stable image had been published yet. Return to stable once one ships.

## Carried over from M0
* ~~Third-party GitHub Actions were pinned by version tag.~~ Resolved in M7: pinned to commit SHAs, CI tool images to digests, with Dependabot updates.
* **Container base images are pinned by tag, not digest.**
* **ESLint is held at 9.x** because `eslint-plugin-jsx-a11y` does not yet support ESLint 10. ESLint 9 is past end of support; upgrade when the plugin does.
* **Redaction is pattern-based.** It reduces the risk of leaks but cannot guarantee that a secret in an unfamiliar format will be caught. The primary control is not logging payloads at all.
* **The target lab is intentionally insecure** and is designed only for the internal compose network.
