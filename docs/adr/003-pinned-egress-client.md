# ADR-003: One outbound HTTP client with DNS pinning

Status: Accepted (M3). Date: 2026-11-28.

## Context
APIShield's purpose is to send attack-like requests. The SPEC requires that imported server URLs never cause outbound requests, that scans only reach explicitly registered and authorised targets, and that SSRF is prevented. A hostname check alone is bypassable in three ways:
* **DNS rebinding:** the name resolves to a safe address when checked and to `169.254.169.254` when connected.
* **Redirects:** an allowlisted target answers `302` to an internal address.
* **Proxy settings:** proxy variables in the environment reroute traffic.

## Decision
All scan traffic goes through `app/security/egress.py:SafeHttpClient`:
* **URL policy:** http/https only, no userinfo, and the host must exactly match `APISHIELD_TARGET_HOST_ALLOWLIST` (hostnames only, operator-set, never editable in the UI).
* **Address policy:** a custom `httpcore.NetworkBackend` resolves the host once per connection and rejects it if any answer falls in a blocked range: loopback, link-local/metadata, multicast, reserved, and NAT64/6to4/IPv4-mapped forms of those. It then connects to the validated IP. TLS still verifies the original hostname.
* **No redirects, no proxies:** `follow_redirects=False` and `trust_env=False`.
* **Bounds:** bounded connect and read timeouts, and a cap on decoded response bytes, which also covers compression bombs.

Private RFC 1918 ranges are allowed, because the bundled lab lives on a private Docker network. The hostname allowlist is what authorises a target.

## Consequences
* There's one place to review and test egress rules; the tests run against a real local socket server.
* Only the first validated address is used, so there's no multi-address failover.
* An allowlisted public hostname whose DNS an attacker controls could point at another private address. The allowlist is operator-controlled for exactly this reason.
