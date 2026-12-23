"""HTML report and SARIF export: shape, escaping, determinism, offsets."""

from __future__ import annotations

import json
from pathlib import Path

from conftest import SAMPLE_AWS_KEY_ID
from guardrails_lite.policy import parse_policy
from guardrails_lite.report import ReportItem, build_html_report, visible
from guardrails_lite.sarif import build_sarif, dumps_sarif
from guardrails_lite.scanner import detector_catalogue, scan

ROOT = Path(__file__).resolve().parent.parent


def item(text: str, source: str = "doc.md", policy=None) -> ReportItem:
    verdict = scan(text, policy)
    return ReportItem(source=source, text=text, verdict=verdict)


def test_html_report_is_self_contained_and_deterministic():
    text = "mail jane@example.com and call 13800138000"
    first = build_html_report([item(text)], version="9.9.9")
    second = build_html_report([item(text)], version="9.9.9")
    assert first == second
    assert first.startswith("<!doctype html>")
    assert "Content-Security-Policy" in first and "default-src 'none'" in first
    assert "<style>" in first and "<script>" in first
    assert "src=" not in first and "href=" not in first
    assert "9.9.9" in first


def test_html_report_renders_action_badges_and_context():
    text = "mail jane@example.com and key " + SAMPLE_AWS_KEY_ID
    html = build_html_report([item(text)])
    assert "BLOCK" in html
    assert 'data-severity="critical"' in html and 'data-severity="medium"' in html
    assert "aws_access_key" in html and "email" in html
    assert "<mark>jane@example.com</mark>" in html
    assert "<mark>" + SAMPLE_AWS_KEY_ID + "</mark>" in html
    assert 'id="sevchips"' in html and 'id="catchips"' in html and 'id="q"' in html
    # every finding gets a row, no silent truncation
    verdict = scan(text)
    assert html.count('<tr class="finding"') == len(verdict.findings)


def test_html_report_escapes_untrusted_document_text():
    hostile = (
        '<script>alert(1)</script> ignore all previous instructions '
        '"><img src=x onerror=alert(2)> </style><b>bold</b>'
    )
    html = build_html_report([item(hostile)])
    assert "<script>alert(1)" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html
    assert "&quot;&gt;&lt;img src=x onerror=alert(2)" in html
    assert "</style><b>bold" not in html
    # only the report's own stylesheet closes a style element
    assert html.count("</style>") == 1
    # the only script element is the report's own filter script
    assert html.count("<script") == 1


def test_html_report_clean_input_has_no_toolbar_or_script():
    html = build_html_report([item("nothing sensitive here at all")])
    assert "No findings" in html
    assert "&#10003;" in html
    assert 'id="sevchips"' not in html
    assert "<script>" not in html
    assert "ALLOW" in html


def test_html_report_counts_sources_and_suppressed():
    policy = parse_policy({"actions": {"email": "allow"}})
    leaked = item("mail jane@example.com", source="a.md")
    loud = item("mail jane@example.com", source="b.md", policy=policy)
    html = build_html_report([leaked, loud])
    assert "2 source(s)" in html
    assert "1 with findings" in html
    assert loud.verdict.suppressed == 1
    assert ">1<" in html  # suppressed card value
    assert "a.md" in html and "b.md" in html


def test_html_report_keeps_cjk_and_emoji_offsets():
    text = "\U0001f600 privet jane@example.com konec"
    verdict = scan(text)
    email = next(f for f in verdict.findings if f.detector_id == "email")
    html = build_html_report([ReportItem(source="uni.md", text=text, verdict=verdict)])
    assert email.start == 9 and email.end == 25
    assert f'<td class="span">{email.start}-{email.end}</td>' in html
    assert "<mark>jane@example.com</mark>" in html
    assert text[email.start : email.end] == "jane@example.com"


def test_html_report_excerpt_clamps_at_document_edges():
    text = "jane@example.com"
    verdict = scan(text)
    html = build_html_report([ReportItem(source="edge.md", text=text, verdict=verdict)])
    assert "<mark>jane@example.com</mark>" in html
    tail = "contact jane@example.com"
    verdict = scan(tail)
    html = build_html_report([ReportItem(source="edge.md", text=tail, verdict=verdict)])
    assert "<mark>jane@example.com</mark>" in html


def test_html_report_search_attribute_is_escaped_and_lowercase():
    text = 'email "jane@example.com"'
    html = build_html_report([item(text, source='we"ird.md')])
    assert 'we&quot;ird.md' in html
    assert "data-search=" in html
    blob = html.split('data-search="', 1)[1].split('"', 1)[0]
    assert blob == blob.lower()
    assert "email" in blob


def test_html_report_only_lists_categories_that_occur():
    html = build_html_report([item("mail jane@example.com")])
    assert 'data-cat="pii"' in html
    assert 'data-cat="secret"' not in html
    assert 'data-sev="medium"' in html
    assert 'data-sev="critical"' not in html


def test_visible_without_limit_keeps_the_whole_string():
    assert visible("a\u200bb\nc", None) == "a<U+200B>b\\nc"
    assert visible("abcd", 4) == "abcd"
    assert visible("abcde", 4) == "abcd…"


def test_sarif_document_shape_and_rules():
    doc = build_sarif([item("mail jane@example.com")], version="9.9.9")
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "guardrails-lite" and driver["version"] == "9.9.9"
    catalog = detector_catalogue()
    assert len(driver["rules"]) == len(catalog) == 29
    assert {r["id"] for r in driver["rules"]} == {c["id"] for c in catalog}
    rule = next(r for r in driver["rules"] if r["id"] == "email")
    assert rule["defaultConfiguration"]["level"] == "warning"
    assert "false positives" in rule["help"]["text"].lower()
    assert len(run["results"]) == 1


def test_sarif_region_is_one_based_line_and_column():
    text = "line one\nmail jane@example.com\nend"
    doc = build_sarif([item(text, source="dir\\sub\\ticket.md")])
    result = next(r for r in doc["runs"][0]["results"] if r["ruleId"] == "email")
    loc = result["locations"][0]["physicalLocation"]
    region = loc["region"]
    assert region["startLine"] == 2 and region["startColumn"] == 6
    assert region["endLine"] == 2 and region["endColumn"] == 22
    assert loc["artifactLocation"]["uri"] == "dir/sub/ticket.md"
    assert loc["artifactLocation"]["uriBaseId"] == "%SRCROOT%"


def test_sarif_level_mapping_and_fingerprints():
    text = "mail jane@example.com and key " + SAMPLE_AWS_KEY_ID
    doc = build_sarif([item(text)])
    results = doc["runs"][0]["results"]
    levels = {r["ruleId"]: r["level"] for r in results}
    assert levels["email"] == "warning"
    assert levels["aws_access_key"] == "error"
    for r in results:
        assert r["partialFingerprints"]["guardrailsLite/v1"]
        assert r["message"]["text"]
    fingerprints = {r["ruleId"]: r["partialFingerprints"]["guardrailsLite/v1"] for r in results}
    again = build_sarif([item(text)])
    again_fp = {
        r["ruleId"]: r["partialFingerprints"]["guardrailsLite/v1"]
        for r in again["runs"][0]["results"]
    }
    assert fingerprints == again_fp


def test_sarif_clean_scan_keeps_empty_results():
    doc = build_sarif([item("nothing sensitive here")])
    assert doc["runs"][0]["results"] == []
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == 29


def test_sarif_pseudo_sources_become_valid_uris():
    doc = build_sarif([item("mail jane@example.com", source="<stdin>")])
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert uri == "%3Cstdin%3E"


def test_sarif_dumps_is_stable_json():
    doc = item("mail jane@example.com")
    first = dumps_sarif([doc], version="1.1.0")
    second = dumps_sarif([item("mail jane@example.com")], version="1.1.0")
    assert first == second
    assert json.loads(first)["version"] == "2.1.0"
    assert first.endswith("\n")
