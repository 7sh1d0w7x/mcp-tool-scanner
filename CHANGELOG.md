# Changelog

All notable changes to this project are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- Publication-boundary guard (`scripts/boundary_guard.py`) with regression
  tests for Git staging/tree, npm pack, Cargo package, Tauri resources and
  release archive scans, plus explicit release-asset allowlists and
  `MANIFEST.in` exclusions for private/commercial directories.
- Native versioned JSON report output via `--format json`
  (`mcp-tool-scanner-report/v1`), including findings, coverage, incomplete-scan
  reasons and CLI status/exit code. Default text output and exit-code semantics
  are unchanged; diagnostics remain on stderr and invalid input emits no JSON
  report. Standard library only; no new severity, confidence or risk fields.
- GitHub release workflow: pushing a `v*` tag builds the sdist and wheel in a
  read-only job, verifies the tag matches the package version and smoke-tests
  both distributions in isolated temporary environments, writes `SHA256SUMS`,
  verifies the downloaded artifacts in a separate publish job, and publishes
  through a draft release. Checksums are integrity metadata, not a publisher
  signature.
- Opt-in `--fail-on-incomplete` CLI flag that returns exit 2 for incomplete
  scans with findings; the default CLI exit-code contract is unchanged.

### Changed
- Raised the minimum supported Python version from 3.9 to 3.11, aligning the
  declared policy with maintained upstream runtimes and CI.
- CI and release workflows pin external Actions to verified commit SHAs, declare
  least-privilege permissions (`contents: read` by default; only the release
  publish job has `contents: write`), and disable persisted checkout
  credentials. Release build tooling is pinned (`build==1.6.1`), package builds
  pin `setuptools==83.0.0`, and the composite action installs the local package
  with `--no-deps`. README install and action examples recommend pinning a
  reviewed commit instead of tracking `@main`.

### Fixed
- Composite action no longer masks scanner operational failures (exit 2) or
  unexpected exit codes when `fail-on-findings: false`; findings exit 1 remains
  allowed in that mode. The action passes `--fail-on-incomplete`, so incomplete
  scans with findings fail as exit 2 in both modes. `fail-on-findings` is
  validated before installing the local package, so invalid values exit 2
  without invoking pip, and package installation failures exit 2 in both modes.

## [0.1.0] - 2026-11-09

### Added
- First packaged release: `pyproject.toml`, the `mcp-scan` console script,
  `.pre-commit-hooks.yaml` and `SECURITY.md`.
- Install with `pipx install git+https://github.com/7sh1d0w7x/mcp-tool-scanner`.
