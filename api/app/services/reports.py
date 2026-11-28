"""Scan reports and run comparison, built only from stored records.

* Every number in a report is computed from scan_results / findings rows at generation time.
* Every string in a report passes through the pattern redactor again (defence in depth on top
  of evidence-time redaction).
* Markdown output escapes untrusted text (titles and paths come from imported documents and
  target responses) and fences evidence, so a report cannot inject links, HTML or formatting.
* Comparison never calls a finding "resolved" unless the current run re-tested that exact
  check and operation and it passed; otherwise it is "not re-tested".
"""

from __future__ import annotations

import re
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.models import (
    ApiDefinition,
    Environment,
    Finding,
    Project,
    ScanResult,
    ScanRun,
    ScanStatus,
    User,
)
from app.security.redaction import redact_text

REPORT_VERSION = "1.0"
GENERATOR = "APIShield 0.6"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
OUTCOMES = ("finding", "passed", "inconclusive", "skipped", "error")
STANDING_LIMITATIONS = (
    "This is an automated, bounded test of operations declared in the imported API "
    "definition, run against one authorised environment. It is not a penetration test.",
    "The absence of findings is not proof of security: see coverage and skipped tests.",
    "Results reflect the target at the time of the run and the identities used.",
)


class ReportNotReadyError(Exception):
    pass


def _scrub(value: Any) -> Any:
    """Pattern-redact every string (keys are already handled at evidence time)."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def _scrub_dict(value: dict[str, Any]) -> dict[str, Any]:
    scrubbed = _scrub(value)
    if not isinstance(scrubbed, dict):  # pragma: no cover - _scrub preserves dict shape
        raise TypeError("scrub changed the report shape")
    return scrubbed


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(UTC).isoformat() if dt else None


def build_report(
    db: DbSession,
    *,
    project: Project,
    run: ScanRun,
    actor: User,
    record_audit: bool = True,
    export_format: str = "json",
) -> dict[str, Any]:
    if run.status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        raise ReportNotReadyError
    env = db.get(Environment, run.environment_id)
    definition = db.get(ApiDefinition, run.definition_id)
    requester = db.get(User, run.created_by) if run.created_by else None
    results = list(
        db.scalars(
            select(ScanResult)
            .where(ScanResult.run_id == run.id, ScanResult.project_id == project.id)
            .order_by(ScanResult.check_id, ScanResult.path, ScanResult.method)
        )
    )
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.run_id == run.id, Finding.project_id == project.id)
            .order_by(Finding.check_id, Finding.path)
        )
    )
    outcome_counts = Counter(r.outcome for r in results)
    severity_counts = Counter(f.severity for f in findings)
    coverage = run.coverage or {}

    report: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "generator": GENERATOR,
        "generated_at": datetime.now(UTC).isoformat(),
        "project": {"id": str(project.id), "name": project.name, "is_demo": project.is_demo},
        "run": {
            "id": str(run.id),
            "status": run.status.value,
            "profile": run.profile,
            "profile_description": coverage.get("profile_description"),
            "target_base_url": run.target_base_url,
            "confirmed_host": run.confirmed_host,
            "environment": {
                "label": env.label if env else None,
                "authorisation_statement": env.authorisation_statement if env else None,
            },
            "definition": {
                "title": definition.title if definition else None,
                "version": definition.version if definition else None,
                "sha256": definition.sha256 if definition else None,
            },
            "requested_by": requester.email if requester else None,
            "created_at": _iso(run.created_at),
            "started_at": _iso(run.started_at),
            "finished_at": _iso(run.finished_at),
            "request_budget": run.request_budget,
            "requests_used": run.requests_used,
            "stopped_reason": coverage.get("stopped_reason"),
            "failure_reason": run.failure_reason,
        },
        "summary": {
            "findings_total": len(findings),
            "findings_by_severity": {s: severity_counts.get(s, 0) for s in SEVERITY_ORDER},
            "tests_total": len(results),
            "tests_by_outcome": {o: outcome_counts.get(o, 0) for o in OUTCOMES},
        },
        "coverage": {
            "endpoints_in_definition": coverage.get("endpoints_in_definition"),
            "identities": coverage.get("identities", []),
            "checks": coverage.get("checks", []),
            "checks_not_in_profile": coverage.get("checks_not_in_profile", []),
        },
        "findings": [
            {
                "id": str(f.id),
                "check_id": f.check_id,
                "check_version": f.check_version,
                "severity": f.severity,
                "confidence": f.confidence,
                "title": f.title,
                "method": f.method,
                "path": f.path,
                "summary": f.summary,
                "observed": f.observed,
                "inference": f.inference,
                "impact": f.impact,
                "remediation": f.remediation,
                "verification": f.verification,
                "reproduction": f.reproduction,
                "evidence": f.evidence,
                "fingerprint": f.fingerprint,
            }
            for f in sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f.severity), f.path))
        ],
        "results": [
            {
                "check_id": r.check_id,
                "method": r.method,
                "path": r.path,
                "outcome": r.outcome,
                "reason": r.reason,
            }
            for r in results
        ],
        "limitations": [*STANDING_LIMITATIONS, *coverage.get("limitations", [])],
    }
    if record_audit:
        audit.record(
            db,
            action="report.export",
            actor_user_id=actor.id,
            project_id=project.id,
            resource_type="scan_run",
            resource_id=run.id,
            details={"format": export_format, "findings": len(findings)},
        )
        db.commit()
    return _scrub_dict(report)


# --- Markdown ------------------------------------------------------------------------------

# Characters with inline meaning. Brackets cover links and images ("![x](y)" needs "[");
# "|" would split table cells. Block markers (#, -, +, >, "1.") only matter at the start of a
# line, and newlines are collapsed, so those are escaped only when the text starts with one.
# Escaping everything else would make the raw report needlessly hard to read.
_MD_INLINE = re.compile(r"([\\`*_\[\]|~])")
_MD_BLOCK_START = re.compile(r"^(\s*)([#+>-]|\d+[.)])")


def md_text(value: object) -> str:
    """Escape untrusted text for inline Markdown: no formatting, links or raw HTML."""
    text = "" if value is None else str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # Collapse newlines so a value can never start a new block.
    text = " ".join(_MD_INLINE.sub(r"\\\1", text).split())
    return _MD_BLOCK_START.sub(lambda m: m.group(1) + "\\" + m.group(2), text, count=1)


def md_code_block(text: str, lang: str = "") -> str:
    """Fence longer than any backtick run in the content, so it cannot be closed early."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{text}\n{fence}"


def render_markdown(report: dict[str, Any]) -> str:
    run, summary, cov = report["run"], report["summary"], report["coverage"]
    lines: list[str] = []
    add = lines.append
    add(f"# APIShield scan report: {md_text(report['project']['name'])}")
    add("")
    if report["project"]["is_demo"]:
        add("> **Demo data.** This report was produced against the bundled synthetic target lab.")
        add("")
    add(
        f"Generated {md_text(report['generated_at'])} by {md_text(report['generator'])} "
        f"(report format {md_text(report['report_version'])})."
    )
    add("")
    add("## Scope")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    rows = [
        ("Target", f"`{md_text(run['target_base_url'])}`"),
        ("Environment", md_text(run["environment"]["label"])),
        ("Authorisation", md_text(run["environment"]["authorisation_statement"])),
        (
            "API definition",
            f"{md_text(run['definition']['title'])} v{md_text(run['definition']['version'])}",
        ),
        ("Definition SHA-256", f"`{md_text(run['definition']['sha256'])}`"),
        ("Profile", f"{md_text(run['profile'])}: {md_text(run['profile_description'])}"),
        ("Requested by", md_text(run["requested_by"])),
        (
            "Started / finished (UTC)",
            f"{md_text(run['started_at'])} / {md_text(run['finished_at'])}",
        ),
        ("Requests used", f"{run['requests_used']} of {run['request_budget']}"),
        ("Status", md_text(run["status"])),
    ]
    for k, v in rows:
        add(f"| {k} | {v} |")
    add("")
    if run["stopped_reason"]:
        add(
            f"> **Stopped early** ({md_text(run['stopped_reason'])}). Tests that did not run are "
            "listed as skipped; they were not tested."
        )
        add("")
    if run["failure_reason"]:
        add(f"> **Run failed:** {md_text(run['failure_reason'])}.")
        add("")

    add("## Summary")
    add("")
    sev = summary["findings_by_severity"]
    add(
        f"- Findings: **{summary['findings_total']}** "
        f"({', '.join(f'{k} {v}' for k, v in sev.items())})"
    )
    tests = summary["tests_by_outcome"]
    add(
        f"- Tests: {summary['tests_total']} planned - "
        + ", ".join(f"{k} {v}" for k, v in tests.items())
    )
    add("")

    add("## Coverage")
    add("")
    add("| Check | Version | Planned | Finding | Passed | Inconclusive | Skipped | Error |")
    add("|---|---|---|---|---|---|---|---|")
    for c in cov["checks"]:
        add(
            f"| {md_text(c['name'])} ({md_text(c['check_id'])}) | {md_text(c['version'])} | "
            f"{c['planned']} | {c['finding']} | {c['passed']} | {c['inconclusive']} | "
            f"{c['skipped']} | {c['error']} |"
        )
    for c in cov["checks_not_in_profile"]:
        add(
            f"| {md_text(c['name'])} ({md_text(c['check_id'])}) | - | not run: "
            f"{md_text(c['reason'])} | | | | | |"
        )
    add("")

    add("## Findings")
    add("")
    if not report["findings"]:
        add(
            "No findings. This means the tests that ran did not observe a weakness; it is not "
            "proof that none exists. See coverage above."
        )
        add("")
    for i, f in enumerate(report["findings"], 1):
        add(f"### {i}. {md_text(f['title'])}")
        add("")
        add(
            f"- **Severity:** {md_text(f['severity'])} | **Confidence:** "
            f"{md_text(f['confidence'])} | **Check:** {md_text(f['check_id'])} "
            f"v{md_text(f['check_version'])}"
        )
        add(f"- **Operation:** `{md_text(f['method'])} {md_text(f['path'])}`")
        add("")
        for heading, key in (
            ("Summary", "summary"),
            ("Observed (fact)", "observed"),
            ("Inference", "inference"),
            ("Impact", "impact"),
            ("Remediation", "remediation"),
            ("Verification", "verification"),
        ):
            add(f"**{heading}.** {md_text(f[key])}")
            add("")
        add("**Reproduction**")
        add("")
        for n, step in enumerate(f["reproduction"], 1):
            add(f"{n}. {md_text(step)}")
        add("")
        add("**Evidence** (redacted)")
        add("")
        for ev in f["evidence"]:
            req = ev.get("request", {})
            body = (
                f"{req.get('method')} {req.get('url')}\nAuthorization: {req.get('authorization')}"
            )
            if "response" in ev:
                resp = ev["response"]
                body += (
                    f"\n\nHTTP {resp.get('status')} ({resp.get('content_type')})\n"
                    f"{resp.get('body_excerpt', '')}"
                    + ("\n... (truncated)" if resp.get("truncated") else "")
                )
            else:
                body += f"\n\nNo response: {ev.get('error')}"
            add(f"- {md_text(ev.get('label'))}")
            add("")
            add(md_code_block(body))
            add("")

    add("## All test results")
    add("")
    add("| Check | Operation | Outcome | Detail |")
    add("|---|---|---|---|")
    for r in report["results"]:
        add(
            f"| {md_text(r['check_id'])} | `{md_text(r['method'])} {md_text(r['path'])}` | "
            f"{md_text(r['outcome'])} | {md_text(r['reason'] or '')} |"
        )
    add("")
    add("## Limitations")
    add("")
    for item in report["limitations"]:
        add(f"- {md_text(item)}")
    add("")
    return "\n".join(lines)


# --- comparison ----------------------------------------------------------------------------


def compare(
    db: DbSession, *, project: Project, current: ScanRun, baseline: ScanRun
) -> dict[str, Any]:
    for r in (current, baseline):
        if r.status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
            raise ReportNotReadyError

    def findings_of(run: ScanRun) -> dict[str, Finding]:
        return {
            f.fingerprint: f
            for f in db.scalars(
                select(Finding).where(Finding.run_id == run.id, Finding.project_id == project.id)
            )
        }

    cur, base = findings_of(current), findings_of(baseline)
    current_results = {
        (r.check_id, r.method, r.path): r
        for r in db.scalars(
            select(ScanResult).where(
                ScanResult.run_id == current.id, ScanResult.project_id == project.id
            )
        )
    }

    def item(f: Finding, **extra: Any) -> dict[str, Any]:
        return {
            "fingerprint": f.fingerprint,
            "check_id": f.check_id,
            "title": f.title,
            "severity": f.severity,
            "method": f.method,
            "path": f.path,
            **extra,
        }

    new = [item(f, current_finding_id=str(f.id)) for fp, f in cur.items() if fp not in base]
    persisting = [
        item(f, current_finding_id=str(f.id), baseline_finding_id=str(base[fp].id))
        for fp, f in cur.items()
        if fp in base
    ]
    resolved, not_retested = [], []
    for fp, f in base.items():
        if fp in cur:
            continue
        result = current_results.get((f.check_id, f.method, f.path))
        if result is not None and result.outcome == "passed":
            resolved.append(item(f, baseline_finding_id=str(f.id), current_reason=result.reason))
        else:
            not_retested.append(
                item(
                    f,
                    baseline_finding_id=str(f.id),
                    current_outcome=result.outcome if result else "not planned",
                    current_reason=(
                        result.reason
                        if result
                        else "this check did not run on this operation in the current run"
                    ),
                )
            )

    warnings = []
    if current.environment_id != baseline.environment_id:
        warnings.append(
            "Runs target different environments: differences describe the two "
            "targets, not a change over time."
        )
    if current.definition_id != baseline.definition_id:
        warnings.append("Runs used different API definitions.")
    if current.profile != baseline.profile:
        warnings.append(f"Runs used different profiles ({baseline.profile} -> {current.profile}).")
    if (current.coverage or {}).get("stopped_reason"):
        warnings.append(
            "The current run stopped early; some baseline findings could not be re-tested."
        )

    key = lambda x: (SEVERITY_ORDER.index(x["severity"]), x["path"])  # noqa: E731
    return _scrub_dict(
        {
            "current_run_id": str(current.id),
            "baseline_run_id": str(baseline.id),
            "warnings": warnings,
            "counts": {
                "new": len(new),
                "persisting": len(persisting),
                "resolved": len(resolved),
                "not_retested": len(not_retested),
            },
            "new": sorted(new, key=key),
            "persisting": sorted(persisting, key=key),
            "resolved": sorted(resolved, key=key),
            "not_retested": sorted(not_retested, key=key),
        }
    )


def get_run(db: DbSession, project_id: uuid.UUID, run_id: uuid.UUID) -> ScanRun | None:
    return db.scalar(select(ScanRun).where(ScanRun.id == run_id, ScanRun.project_id == project_id))
