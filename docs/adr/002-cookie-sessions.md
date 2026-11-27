# ADR-002: Server-side cookie sessions with CSRF protection

Status: Accepted (M0). Implementation in M1. Date: 2026-11-27.

## Context
The SPA and API share an origin through the nginx proxy. The shared standard forbids storing browser bearer tokens in localStorage and requires CSRF protection when cookie sessions are used.

## Decision
* Sessions are opaque random IDs (≥ 256 bits) stored hashed in PostgreSQL, with idle and absolute expiry.
* The cookie is `HttpOnly; SameSite=Strict; Path=/api`, plus `Secure` whenever `APISHIELD_SESSION_COOKIE_SECURE=true`. That setting is mandatory in production and enforced at startup.
* The session ID rotates on login (prevents fixation) and the row is deleted on logout.
* CSRF uses a double-submit token: a readable cookie whose value must be echoed in `X-CSRF-Token` on every unsafe method, compared in constant time. `SameSite=Strict` is defence in depth, not the only control.
* Passwords are hashed with Argon2id. Login is rate-limited per IP and username.

## Consequences
* No token is ever reachable from JavaScript. An ESLint rule bans `localStorage`/`sessionStorage`.
* Server-side sessions make revocation immediate, at the cost of one DB lookup per request.
* Non-browser clients (CI scripts) will need a separate token mechanism if one is ever required. That is out of scope for the MVP.
