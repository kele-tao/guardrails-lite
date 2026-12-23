"""SARIF 2.1.0 export, so a scan can be uploaded to GitHub code scanning.

One scan of one or more sources becomes one SARIF ``run``: the driver carries
the detector registry as ``rules`` (id, description, false-positive note as
``help``, category/severity as properties) and every finding becomes a
``result`` with a region whose ``startLine``/``startColumn``/``endLine``/
``endColumn`` are 1-based and derived from the finding's character offsets.
Level mapping is total and independent of the policy's action: ``critical`` and
``high`` map to ``error``, ``medium`` to ``warning``, ``low`` and ``info`` to
``note``. A clean scan emits ``results: []`` rather than dropping the key.

The document is deterministic: no timestamps, no hostnames, and fingerprints
are a hash of the detector, source path and span, so re-running over unchanged
text produces the same file byte for byte.
"""

from __future__ import annotations

import bisect
import hashlib
import json
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

from .model import Finding
from .report import ReportItem
from .scanner import detector_catalogue

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_URI = "https://github.com/kele-tao/guardrails-lite"

#: SARIF result levels. There is no "critical" level in SARIF, so the two
#: highest severities collapse to "error".
LEVEL_BY_SEVERITY = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _line_starts(text: str) -> list[int]:
    """Character offset of the first character of every line."""
    starts = [0]
    for index, ch in enumerate(text):
        if ch == "\n":
            starts.append(index + 1)
    return starts


def _position(starts: list[int], offset: int) -> tuple[int, int]:
    """Return 1-based (line, column) for a character offset."""
    line = bisect.bisect_right(starts, offset) - 1
    line = max(0, min(line, len(starts) - 1))
    return line + 1, offset - starts[line] + 1


def _uri(source: str) -> str:
    """Percent-encode a source path into a valid URI reference.

    Backslashes become forward slashes so a scan on Windows still points at the
    repository-relative file; ``<stdin>`` and other pseudo-sources are encoded
    rather than emitted raw, which would not be a legal URI.
    """
    normalised = source.replace("\\", "/")
    return quote(normalised, safe="/:._-~()")


def _rules() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for entry in detector_catalogue():
        severity = str(entry["severity"])
        note = str(entry["false_positives"]).rstrip(".")
        rules.append(
            {
                "id": entry["id"],
                "name": entry["name"],
                "shortDescription": {"text": str(entry["description"])},
                "fullDescription": {
                    "text": f"{entry['description']} False positives: {note}."
                },
                "help": {
                    "text": (
                        f"{entry['description']} Known false positives: {note}. "
                        "Silence them with a policy allowlist."
                    )
                },
                "defaultConfiguration": {
                    "level": LEVEL_BY_SEVERITY.get(severity, "note"),
                },
                "properties": {
                    "category": entry["category"],
                    "severity": severity,
                    "action": entry["action"],
                    "tags": ["security", str(entry["category"])],
                },
            }
        )
    return rules


def _fingerprint(source: str, f: Finding) -> str:
    payload = f"{f.detector_id}\x1f{source}\x1f{f.start}\x1f{f.end}\x1f{f.text}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _result(source: str, starts: list[int], f: Finding) -> dict[str, Any]:
    start_line, start_col = _position(starts, f.start)
    end_line, end_col = _position(starts, f.end)
    message = (
        f"{f.name} ({f.severity}, score {f.score:.2f}) matched {f.length} character(s) "
        f"at {f.start}-{f.end}: {f.text[:80]!r}"
    )
    return {
        "ruleId": f.detector_id,
        "level": LEVEL_BY_SEVERITY.get(f.severity, "note"),
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(source), "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": start_line,
                        "startColumn": start_col,
                        "endLine": end_line,
                        "endColumn": end_col,
                    },
                }
            }
        ],
        "partialFingerprints": {"guardrailsLite/v1": _fingerprint(source, f)},
        "properties": {
            "category": f.category,
            "severity": f.severity,
            "score": round(f.score, 4),
            "start": f.start,
            "end": f.end,
            "note": f.note,
        },
    }


def build_sarif(items: Sequence[ReportItem], *, version: str = "") -> dict[str, Any]:
    """Build a SARIF 2.1.0 document for a sequence of scanned sources."""
    results: list[dict[str, Any]] = []
    for item in items:
        if not item.verdict.findings:
            continue
        starts = _line_starts(item.text)
        for f in item.verdict.findings:
            results.append(_result(item.source, starts, f))
    driver: dict[str, Any] = {
        "name": "guardrails-lite",
        "informationUri": TOOL_URI,
        "semanticVersion": version or "0.0.0",
        "rules": _rules(),
        "properties": {"tags": ["security", "llm", "pii"]},
    }
    if version:
        driver["version"] = version
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def dumps_sarif(items: Sequence[ReportItem], *, version: str = "") -> str:
    """Serialise :func:`build_sarif` as stable, indented JSON."""
    return json.dumps(build_sarif(items, version=version), indent=2, ensure_ascii=False) + "\n"
