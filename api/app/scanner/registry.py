"""Ordered check registry. Read-only checks run first; the extended profile's checks
(MASS-001 writes and restores; RATE-001 sends failed logins) run last so their side
effects can never influence the read-only results of the same run."""

from __future__ import annotations

from app.scanner.checks import (
    BASELINE,
    EXTENDED,
    BrokenObjectLevelAuthorization,
    Check,
    UnauthenticatedAccess,
)
from app.scanner.checks_m5 import (
    LoginRateLimit,
    MassAssignment,
    RoleBoundary,
    SensitiveDataExposure,
)

CHECKS: tuple[Check, ...] = (
    UnauthenticatedAccess(),
    BrokenObjectLevelAuthorization(),
    RoleBoundary(),
    SensitiveDataExposure(),
    MassAssignment(),
    LoginRateLimit(),
)
PROFILE_DESCRIPTIONS = {
    BASELINE: "Read-only: GET requests only.",
    EXTENDED: (
        "Baseline plus MASS-001 (modifies and restores a test identity's own resource) and "
        "RATE-001 (up to 20 failed logins for a non-existent username)."
    ),
}


def checks_for(profile: str) -> tuple[list[Check], list[Check]]:
    included = [c for c in CHECKS if profile in c.profiles]
    excluded = [c for c in CHECKS if profile not in c.profiles]
    return included, excluded
