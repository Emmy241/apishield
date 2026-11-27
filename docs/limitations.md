# Known limitations

This is a living list, updated every milestone.

## As of M0
* **No product features yet.** M0 delivers the platform skeleton only: config, health, logging, migrations baseline, shell UI and CI.
* **The Alembic baseline is empty.** The first tables arrive in M1.
* **Third-party GitHub Actions are pinned by version tag, not commit SHA.** Pin them by SHA (for example with Dependabot or `pinact`) once the repository is on GitHub.
* **Container base images are pinned by tag, not digest.**
* **ESLint is held at 9.x** because `eslint-plugin-jsx-a11y` does not yet support ESLint 10. ESLint 9 is past end of support; upgrade when the plugin does.
* **Redaction is pattern-based.** It reduces the risk of leaks but cannot guarantee that a secret in an unfamiliar format will be caught. The primary control is not logging payloads at all.
* **The target lab is intentionally insecure** and is designed only for the internal compose network.
