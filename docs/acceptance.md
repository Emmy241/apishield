# Acceptance criteria and evidence

These are the criteria from `SPEC.md`, each with the automated evidence that covers it. Integration tests run against PostgreSQL in CI. "Compose e2e" means checks against the running stack through nginx, which CI repeats in its `containers` job.

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Valid OpenAPI JSON/YAML imports; malformed and oversized documents are safely rejected | ✅ | `tests/unit/test_openapi_parser.py` (malformed input, alias bombs, deep nesting, object tags, NUL); `tests/integration/test_definitions.py` (413 with and without Content-Length, 415, 422); nginx 3 MB cap in compose e2e |
| 2 | Endpoint inventory is correct for supplied fixtures | ✅ | Golden inventories for `target_lab.yaml`, `petstore.json` and `security_overrides.yaml` (`test_openapi_parser.py`) |
| 3 | Local vulnerable API is the default target | ✅ | `seed-demo` registers the lab's `/vuln` and `/fixed` (`test_environments.py::test_seed_registers_lab_as_default_target`); allowlist default is `target-lab` |
| 4 | No scan starts without a registered environment and explicit confirmation | ✅ | Strict `confirm_authorised: true` at registration, plus typed host confirmation per scan (`test_environments.py`, `test_scans.py::test_typed_host_confirmation_required`) |
| 5 | Imported server URLs can't cause arbitrary outbound requests or SSRF | ✅ | Network-guarded import (`test_definitions.py::test_import_never_contacts_declared_servers`); local-only `$ref`s; `SafeHttpClient` tested against a live socket server for DNS rebinding, redirect to metadata and blocked ranges (`test_egress.py`, ADR-003) |
| 6 | BOLA test shows cross-user access on the vulnerable fixture and denial on the fixed one | ✅ | `test_scans.py::test_bola_found_on_vulnerable_lab` / `test_bola_not_found_on_fixed_lab` against the real lab; Playwright journey; [case study](case-study.md) |
| 7 | Unauthenticated and role-boundary checks produce evidence-backed results | ✅ | `test_scans.py::test_unauthenticated_check_produces_evidence_backed_results`; `test_scans_m5.py::test_role_boundary_found_on_vuln` / `..._passes_on_fixed` |
| 8 | Secrets and tokens are redacted from logs, findings and exports | ✅ | Redaction unit tests; database dumps in `test_scans.py`/`test_scans_m5.py`; canary checks in `test_reports.py`; compose e2e scans every container log and both report formats for the lab password, session cookie and CSRF token |
| 9 | Project data is isolated by server-side authorization | ✅ | `test_authz_matrix.py`: 28 routes × 6 caller types, plus no existence oracle and no mutation on denial; scoping mutation-tested at every milestone |
| 10 | Timeouts, concurrency and request budgets are enforced | ✅ | `test_scans.py`: budget proven against the lab's own counter, run deadline, cancellation, DB constraint; `test_egress.py` (timeouts, size cap, gzip bomb) |
| 11 | Reports contain actual run data and limitations | ✅ | `test_reports.py::test_report_numbers_equal_database_counts`, `..._states_scope_and_limitations`; compose e2e |
| 12 | Clean Docker Compose setup works from a clean clone | ✅ | `scripts/demo.sh`, verified from a fresh `git clone` (M7); CI `containers` job builds and starts from `.env.example` |

## Release checks (shared engineering standard)

| Check | Evidence |
|---|---|
| Lint, format, type checks | ruff, mypy (strict), ESLint (incl. jsx-a11y), Prettier, `tsc`, all in CI |
| Unit, integration, negative authz and security regression tests | API, lab and web suites in CI |
| Browser smoke tests | Playwright journey (`web/e2e/smoke.spec.ts`) in CI against the live stack |
| API fuzzing | Schemathesis in CI: no 5xx across all operations (found and fixed the NUL-byte 500 in M7) |
| Secret scanning, SAST, dependency and container scanning | Gitleaks (full history), Semgrep, OSV-Scanner, Trivy (HIGH/CRITICAL) |
| Supply chain | Actions pinned to commit SHAs, tool images to digests, lockfiles; Dependabot |
| Threat model, limitations, ADRs, operator guide, case study | `docs/` |
