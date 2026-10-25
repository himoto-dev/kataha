"""Report drafting and guarded submission."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .client import H1Client
from .cvss import CvssError, Vector
from .policy import Policy
from .store import Store

TEMPLATE = """## Summary

{summary}

## Affected asset

- Asset: {asset}
- Scope type: {scope_type}
- Authentication required: {auth}

## Steps to reproduce

{steps}

## Proof of concept

{poc}

## Impact

{impact}

## Remediation

{remediation}

## Notes

- Tested at: {tested_at}
- CVSS v3.1: {cvss_vector} ({cvss_score}, {severity})
"""

FENCE = chr(96) * 3


@dataclass
class Draft:
    handle: str
    title: str
    body: str
    severity: str
    cvss_vector: str = ""
    cvss_score: float = 0.0
    weakness_id: int | None = None
    structured_scope_id: int | None = None
    finding_id: int | None = None
    warnings: list[str] = field(default_factory=list)

    def attributes(self) -> dict:
        # The report_intents endpoint names the body field "description".
        # Sending "vulnerability_information" is rejected as an invalid
        # parameter even though the reports endpoint accepts that name.
        attrs: dict = {
            "team_handle": self.handle,
            "title": self.title,
            "description": self.body,
            "impact": self.impact_line(),
            "severity_rating": self.severity,
        }
        if self.weakness_id:
            attrs["weakness_id"] = self.weakness_id
        if self.structured_scope_id:
            attrs["structured_scope_id"] = self.structured_scope_id
        return attrs

    def impact_line(self) -> str:
        for block in self.body.split("## "):
            if block.lower().startswith("impact"):
                return block.split("\n", 1)[-1].strip()
        return self.title

    def as_dict(self) -> dict:
        return {
            "handle": self.handle,
            "title": self.title,
            "severity": self.severity,
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "weakness_id": self.weakness_id,
            "structured_scope_id": self.structured_scope_id,
            "finding_id": self.finding_id,
            "warnings": self.warnings,
        }


def fenced(text: str, lang: str = "") -> str:
    """Wrap a PoC in a fenced block unless the author already did."""
    body = text.strip()
    if FENCE in body:
        return body
    return FENCE + lang + "\n" + body + "\n" + FENCE


def severity_from_vector(vector: str) -> tuple[str, float]:
    parsed = Vector.parse(vector)
    return parsed.severity(), parsed.base_score()


def build_draft(
    *,
    handle: str,
    title: str,
    summary: str,
    asset: str,
    steps: list[str],
    poc: str,
    impact: str,
    remediation: str,
    cvss_vector: str,
    scope_type: str = "URL",
    auth: str = "yes",
    weakness_id: int | None = None,
    structured_scope_id: int | None = None,
) -> Draft:
    warnings: list[str] = []
    try:
        severity, score = severity_from_vector(cvss_vector)
    except CvssError as exc:
        severity, score = "medium", 0.0
        warnings.append(f"CVSS vector rejected: {exc}; defaulted to medium")

    numbered = "\n".join(f"{i}. {line}" for i, line in enumerate(steps, start=1))
    body = TEMPLATE.format(
        summary=summary.strip(),
        asset=asset,
        scope_type=scope_type,
        auth=auth,
        steps=numbered,
        poc=fenced(poc),
        impact=impact.strip(),
        remediation=remediation.strip(),
        tested_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        cvss_vector=cvss_vector,
        cvss_score=score,
        severity=severity,
    )
    if len(steps) in (0, 1, 2):
        warnings.append("fewer than 3 reproduction steps; reviewers usually bounce these")
    if not poc.strip():
        warnings.append("empty PoC section")
    return Draft(
        handle=handle,
        title=title,
        body=body,
        severity=severity,
        cvss_vector=cvss_vector,
        cvss_score=score,
        weakness_id=weakness_id,
        structured_scope_id=structured_scope_id,
        warnings=warnings,
    )


def save_draft(store: Store, draft: Draft, *, asset: str, vuln_class: str, parameter: str = "") -> int:
    finding_id, created = store.add_finding(
        draft.handle,
        draft.title,
        asset,
        vuln_class,
        severity=draft.severity,
        cvss_vector=draft.cvss_vector,
        cvss_score=draft.cvss_score,
        impact=draft.impact_line(),
        detail=draft.body,
    )
    if not created:
        rows = [r for r in store.findings(draft.handle) if r["title"] == draft.title]
        if rows:
            finding_id = int(rows[0]["id"])
    store.save_draft(finding_id, draft.handle, draft.title, draft.body)
    draft.finding_id = finding_id
    return finding_id


@dataclass
class SubmissionResult:
    ok: bool
    handle: str
    intent_id: str = ""
    report_id: str = ""
    state: str = ""
    detail: str = ""
    dry_run: bool = False

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "handle": self.handle,
            "intent_id": self.intent_id,
            "report_id": self.report_id,
            "state": self.state,
            "detail": self.detail,
            "dry_run": self.dry_run,
        }


def submit(client: H1Client, store: Store, policy: Policy, draft: Draft, *, confirm: bool = False, two_stage: bool = True) -> SubmissionResult:
    if draft.finding_id is None:
        raise ValueError("draft is not persisted; call save_draft first")

    policy.require_submission(draft.handle)

    if client.dry_run:
        payload = {"data": {"type": "report_intent", "attributes": draft.attributes()}}
        return SubmissionResult(
            ok=True, handle=draft.handle, state="dry_run",
            detail=json.dumps(payload, ensure_ascii=False)[:2000], dry_run=True,
        )

    if policy.cfg.safety.require_confirm and not confirm:
        raise ValueError("confirmation required: rerun with confirm enabled")

    if two_stage:
        created = client.create_report_intent(draft.attributes())
        intent_id = extract_id(created)
        result = client.submit_report_intent(intent_id)
        report_id = extract_report_id(result)
        store.mark_submitted(draft.finding_id, intent_id, report_id, draft.severity)
        return SubmissionResult(
            ok=True, handle=draft.handle, intent_id=intent_id, report_id=report_id,
            state="submitted", detail=json.dumps(result, ensure_ascii=False)[:2000],
        )

    created = client.create_report(draft.attributes())
    report_id = extract_id(created)
    store.mark_submitted(draft.finding_id, "", report_id, draft.severity)
    return SubmissionResult(ok=True, handle=draft.handle, report_id=report_id, state="created")


def extract_id(payload: dict) -> str:
    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, dict):
        return str(data.get("id") or "")
    if isinstance(data, list) and data:
        return str(data[0].get("id") or "")
    return ""


def extract_report_id(payload: dict) -> str:
    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, dict):
        rel = (data.get("relationships") or {}).get("report") or {}
        inner = (rel.get("data") or {}) if isinstance(rel, dict) else {}
        if inner.get("id"):
            return str(inner["id"])
        return str(data.get("id") or "")
    return ""


def render_markdown(draft: Draft) -> str:
    head = f"# {draft.title}\n\nSeverity: {draft.severity} | CVSS: {draft.cvss_vector} ({draft.cvss_score})\n"
    if draft.warnings:
        head += "\nLocal review warnings:\n" + "\n".join(f"- {w}" for w in draft.warnings) + "\n"
    return head + "\n" + draft.body


def write_draft_file(draft: Draft, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_markdown(draft), encoding="utf-8")
    return p
