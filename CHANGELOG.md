# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-23

### Added

- `scan --html PATH`: one self-contained HTML report per run (inline CSS/JS, CSP
  meta that forbids network access) with a verdict banner, severity and category
  breakdowns, a CSS donut, filter chips by severity and category, live search and
  a highlighted context excerpt per finding. Byte-identical across runs.
- `scan --sarif PATH`: SARIF 2.1.0 export with all 29 detectors as rules, 1-based
  line/column regions computed from the character offsets, stable
  `guardrailsLite/v1` fingerprints and a cross-platform `artifactLocation.uri`.
  Ready for `github/codeql-action/upload-sarif`.
- `report.py` (`build_html_report`, `ReportItem`, `visible`) and `sarif.py`
  (`build_sarif`, `dumps_sarif`) are exported from the package, so both reports
  can be built from the library without the CLI.
- A closing `summary` line for directory and multi-file scans: files scanned,
  files with findings, total findings and the worst action.

### Changed

- Terminal output: bold coloured severity and action labels, a per-severity tally
  line and a `by category` line, bold detector ids, a recall bar per family in
  `bench`, and a category tally in `detectors`.
- Colour now follows the `NO_COLOR` / `FORCE_COLOR` conventions in addition to
  TTY detection, so pipes and screenshot harnesses can request ANSI output.

### Fixed

- Package description said 28 detectors; the registry has 29.
- The `bench` screenshot in the README was rendered from an older layout.

## [1.0.0] - 2026-11-23

### Added

- 29 detectors across four categories (PII, secrets, encoding, injection), each
  with an id, severity, description and a written false-positive note.
- Span-accurate scanning with deterministic overlap resolution: every finding
  carries character offsets into the original document.
- Span-preserving streaming scanner: entity offsets are identical whether a
  document is scanned in one call or in 8 KiB chunks.
- Policy engine supporting JSON and a documented YAML subset, per-detector
  actions, severity and score thresholds, allowlists (literal or regex,
  wildcard detector supported) and custom regex rules.
- Redaction with three strategies: stable HMAC pseudonyms, shape-preserving
  masks, and removal; reversible maps only when explicitly requested.
- CLI: `scan`, `redact`, `bench`, `detectors`, `policy` with documented exit
  codes (0 clean, 1 findings, 2 usage error) and JSON output everywhere.
- Labelled corpus of 99 samples (79 positive, 20 negative) and a benchmark
  harness that publishes its own false negatives and false positives.
- Throughput benchmark for the default and fast policies, plus a streaming
  equivalence check.

### Known limitations

- Detectors are tuned for English; non-English instruction overrides are not
  caught (see docs/ROADMAP.md).
- A general repeated-phrase rule was replaced by word-run and line-run rules to
  keep scanning linear; the tradeoff is documented in docs/ROADMAP.md.
- Token-flood detectors are chunk-local when streaming, because a flood is a
  property of the whole document rather than of a span.
