#!/usr/bin/env python3
"""Guard the public/private publication boundary.

Standard-library only. Inspects:
  * git index/staging, tracked files and HEAD tree;
  * npm package contents via `npm pack --dry-run --json`;
  * Cargo package contents via `cargo package --list`;
  * Tauri bundle resources from `src-tauri/tauri.conf.json`;
  * release/CI artifact directories and zip/tar/deb/rpm archives.

The default deny list catches private-directory names, known commercial
artifacts and common credential-file names. A JSON config may add extra deny
patterns and explicit allowlists. This tool does not contain customer data,
credentials or private implementation.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class GuardError(Exception):
    """A configuration or tooling problem that prevents a trustworthy check."""


DEFAULT_DENY = (
    # private directory conventions
    "internal/**",
    "private/**",
    "private-material/**",
    "pro/**",
    "business/**",
    "enterprise/**",
    "commercial/**",
    "commercial-ip/**",
    "deploy/**",
    "deploy-kit/**",
    "strategy/**",
    "outreach/**",
    "clients/**",
    "customers/**",
    "customer-data/**",
    "recovery-reports/**",
    "phoenix-commercial-ip/**",
    # known private-recovery / commercial artifacts
    "**/mts-gui*/**",
    "**/gui-prototype/**",
    "**/client-report*",
    "**/fleet-receiver/**",
    "**/PRO_BOARD_PRIVATE*",
    "**/check-clones.mjs",
    "**/.watchlist",
    "**/__pycache__/**",
    "**/.pytest_cache/**",
    "**/*.pyc",
    "**/*.pyo",
    # credential / machine-data filenames
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "id_rsa*",
    "id_ed25519*",
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.kdbx",
    "**/id_rsa*",
    "**/id_ed25519*",
)


@dataclass(frozen=True)
class GuardConfig:
    deny: tuple[str, ...]
    allow: dict[str, tuple[str, ...]]
    repository: str | None = None


def _normalize(name: str) -> str:
    text = str(name).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _expand_patterns(patterns: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    expanded: set[str] = set()
    for raw in patterns:
        pattern = _normalize(raw)
        if not pattern:
            continue
        expanded.add(pattern)
        if pattern.startswith("**/"):
            expanded.add(pattern[3:])
        if pattern.endswith("/**"):
            base = pattern[:-3]
            if not base.startswith("**/"):
                expanded.add(f"**/{base}/**")
            elif base.startswith("**/"):
                expanded.add(f"{base[3:]}/**")
        if pattern.startswith("**/") and "/**" in pattern:
            expanded.add(pattern[3:])
    return tuple(sorted(expanded))


def load_config(path: str | Path | None) -> GuardConfig:
    config_path = Path(path) if path is not None else None
    if config_path is None:
        return GuardConfig(deny=_expand_patterns(DEFAULT_DENY), allow={})
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GuardError(f"cannot read config {config_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise GuardError(f"{config_path}: config must be a JSON object")
    if raw.get("schema_version") != 1:
        raise GuardError(f"{config_path}: unsupported schema_version (expected 1)")
    repository = raw.get("repository")
    if repository is not None and not isinstance(repository, str):
        raise GuardError(f"{config_path}: repository must be a string")
    extra_deny = raw.get("extra_deny", [])
    if not isinstance(extra_deny, list) or not all(isinstance(x, str) for x in extra_deny):
        raise GuardError(f"{config_path}: extra_deny must be a list of strings")
    allow_raw = raw.get("allowlist", {})
    if not isinstance(allow_raw, dict):
        raise GuardError(f"{config_path}: allowlist must be an object")
    allow: dict[str, tuple[str, ...]] = {}
    for key, value in allow_raw.items():
        if not isinstance(key, str) or not isinstance(value, list):
            raise GuardError(f"{config_path}: allowlist.{key} must be a list of strings")
        if not all(isinstance(item, str) for item in value):
            raise GuardError(f"{config_path}: allowlist.{key} entries must be strings")
        allow[key] = _expand_patterns(value)
    return GuardConfig(
        deny=_expand_patterns(tuple(DEFAULT_DENY) + tuple(extra_deny)),
        allow=allow,
        repository=repository,
    )


def _matches(name: str, patterns: tuple[str, ...]) -> str | None:
    for pattern in patterns:
        if fnmatch.fnmatchcase(name, pattern):
            return pattern
    return None


def validate_names(
    surface: str,
    names: list[str] | tuple[str, ...] | set[str],
    config: GuardConfig,
    *,
    allow_key: str | None = None,
) -> list[str]:
    violations: list[str] = []
    allow_patterns = config.allow.get(allow_key, ()) if allow_key else ()
    for raw in sorted(set(names)):
        name = _normalize(raw)
        if not name:
            continue
        blocked = _matches(name, config.deny)
        if blocked is not None:
            violations.append(
                f"[{surface}] {name}: blocked — matches prohibited private/commercial pattern {blocked!r}"
            )
            continue
        if allow_patterns and _matches(name, allow_patterns) is None:
            violations.append(
                f"[{surface}] {name}: not in explicit publication allowlist for {allow_key!r}"
            )
    return violations


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> str:
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GuardError(f"required command not found: {cmd[0]}") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no output"
        raise GuardError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n{detail}"
        )
    return result.stdout


def _git(root: Path, *args: str, optional: bool = False) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        if optional:
            return ""
        detail = result.stderr.strip() or result.stdout.strip() or "git failed"
        raise GuardError(f"git {' '.join(args)}: {detail}")
    return result.stdout


def check_git(root: Path, config: GuardConfig) -> tuple[list[str], list[str]]:
    root = root.resolve()
    if not (root / ".git").exists():
        raise GuardError(f"not a git repository: {root}")
    staged = _git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
    tracked = _git(root, "ls-files")
    untracked = _git(root, "ls-files", "--others", "--exclude-standard")
    head = _git(root, "ls-tree", "-r", "--name-only", "HEAD", optional=True)
    names = sorted(
        {
            line.strip()
            for output in (staged, tracked, untracked, head)
            for line in output.splitlines()
            if line.strip()
        }
    )
    return validate_names("git", names, config, allow_key="git"), names


def check_npm(root: Path, config: GuardConfig) -> tuple[list[str], list[str]]:
    root = root.resolve()
    if not (root / "package.json").is_file():
        raise GuardError(f"package.json not found in {root}")
    if shutil.which("npm") is None:
        raise GuardError("npm executable not found")
    output = _run(
        ["npm", "pack", "--dry-run", "--json", "--ignore-scripts"],
        cwd=root,
    )
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        raise GuardError(f"npm pack returned invalid JSON: {exc}") from exc
    entries = list(payload.values()) if isinstance(payload, dict) else payload
    if not isinstance(entries, list) or not entries:
        raise GuardError("npm pack produced no package metadata")
    names: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("files"), list):
            raise GuardError("npm pack JSON is missing files[]")
        for item in entry["files"]:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                names.append(item["path"])
    names = sorted(set(names))
    if not names:
        raise GuardError("npm pack reported an empty file list")
    return validate_names("npm", names, config, allow_key="package"), names


def check_cargo(root: Path, config: GuardConfig) -> tuple[list[str], list[str]]:
    root = root.resolve()
    if not (root / "Cargo.toml").is_file():
        raise GuardError(f"Cargo.toml not found in {root}")
    if shutil.which("cargo") is None:
        raise GuardError("cargo executable not found")
    env = os.environ.copy()
    env["CARGO_NET_OFFLINE"] = "true"
    output = _run(
        ["cargo", "package", "--list", "--allow-dirty"],
        cwd=root,
        env=env,
    )
    names = sorted({line.strip() for line in output.splitlines() if line.strip()})
    if not names:
        raise GuardError("cargo package --list returned an empty file list")
    return validate_names("cargo", names, config, allow_key="package"), names


def _tauri_sources(config_data: dict) -> list[str]:
    bundle = config_data.get("bundle")
    if not isinstance(bundle, dict):
        return []
    sources: list[str] = []

    def add_source(value: object) -> None:
        if isinstance(value, str):
            sources.append(value)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str):
                    sources.append(item)
        elif isinstance(value, dict):
            # Tauri resources map: source path -> destination path.
            for key in value:
                if isinstance(key, str):
                    sources.append(key)

    add_source(bundle.get("resources"))
    linux = bundle.get("linux")
    if isinstance(linux, dict):
        for entry in linux.values():
            if not isinstance(entry, dict):
                continue
            files = entry.get("files")
            if isinstance(files, dict):
                # deb/rpm/appimage files map: destination -> source path.
                for source in files.values():
                    if isinstance(source, str):
                        sources.append(source)
            elif isinstance(files, list):
                add_source(files)
    return sources


def check_tauri(root: Path, config: GuardConfig) -> tuple[list[str], list[str]]:
    root = root.resolve()
    config_path = root / "src-tauri" / "tauri.conf.json"
    if not config_path.is_file():
        raise GuardError(f"Tauri config not found: {config_path}")
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GuardError(f"cannot read {config_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GuardError(f"{config_path}: config must be a JSON object")
    sources = _tauri_sources(data)
    if not sources:
        return [], []
    violations: list[str] = []
    names: list[str] = []
    for source in sorted(set(sources)):
        candidate = config_path.parent / source
        has_glob = any(token in source for token in "*?[")
        matches = sorted(glob.glob(str(candidate), recursive=True)) if has_glob else [str(candidate)]
        if not matches:
            violations.append(f"[tauri] {source}: resource pattern matched no files")
            continue
        for match in matches:
            path = Path(match).resolve()
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                violations.append(
                    f"[tauri] {source}: resolves outside repository root ({path})"
                )
                continue
            if path.is_dir():
                names.extend(
                    item.relative_to(root).as_posix()
                    for item in path.rglob("*")
                    if item.is_file()
                )
            else:
                names.append(rel)
    names = sorted(set(names))
    violations.extend(validate_names("tauri", names, config, allow_key="package"))
    return violations, names


def _safe_member(name: str) -> bool:
    pure = PurePosixPath(name.replace("\\", "/"))
    return not pure.is_absolute() and ".." not in pure.parts


def _archive_members(path: Path) -> list[str] | None:
    if zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as archive:
                return archive.namelist()
        except (OSError, zipfile.BadZipFile) as exc:
            raise GuardError(f"cannot read zip archive {path}: {exc}") from exc
    if tarfile.is_tarfile(path):
        try:
            with tarfile.open(path, "r:*") as archive:
                return archive.getnames()
        except (OSError, tarfile.TarError) as exc:
            raise GuardError(f"cannot read tar archive {path}: {exc}") from exc
    lower = path.name.lower()
    if lower.endswith(".deb"):
        dpkg = shutil.which("dpkg-deb")
        if dpkg is None:
            raise GuardError("dpkg-deb not found; cannot inspect .deb artifact")
        output = _run([dpkg, "--contents", str(path)], cwd=path.parent)
        members: list[str] = []
        for line in output.splitlines():
            fields = line.split(None, 5)
            if len(fields) == 6:
                members.append(fields[5].lstrip("./"))
        return members
    if lower.endswith(".rpm"):
        rpm = shutil.which("rpm")
        if rpm is None:
            raise GuardError("rpm not found; cannot inspect .rpm artifact")
        output = _run([rpm, "-qpl", str(path)], cwd=path.parent)
        return [line for line in output.splitlines() if line.strip()]
    return None


def check_artifacts(
    root: Path, artifact_paths: list[str], config: GuardConfig
) -> tuple[list[str], list[str], list[str]]:
    root = root.resolve()
    if not artifact_paths:
        raise GuardError("at least one --artifact-dir is required")
    violations: list[str] = []
    inspected: list[str] = []
    notes: list[str] = []
    for raw in artifact_paths:
        path = Path(raw)
        if not path.is_absolute():
            path = root / path
        if not path.exists():
            raise GuardError(f"artifact path not found: {raw}")
        files = (
            [path]
            if path.is_file()
            else sorted(item for item in path.rglob("*") if item.is_file())
        )
        if not files:
            raise GuardError(f"artifact path contains no files: {raw}")
        for file in files:
            try:
                rel = file.resolve().relative_to(root).as_posix()
            except ValueError:
                rel = file.name
            violations.extend(
                validate_names("artifacts", [rel], config, allow_key="artifacts")
            )
            members = _archive_members(file)
            if members is None:
                notes.append(
                    f"[artifacts] {rel}: non-archive artifact (filename checked only)"
                )
                inspected.append(rel)
                continue
            for member in members:
                if not _safe_member(member):
                    violations.append(
                        f"[artifacts] {rel}: unsafe archive member path {member!r}"
                    )
            violations.extend(
                validate_names(f"artifacts:{rel}", members, config, allow_key=None)
            )
            inspected.append(rel)
    return violations, inspected, notes


def _surface_result(
    name: str, violations: list[str], count: int, *, sink: list[str]
) -> None:
    sink.extend(violations)
    if violations:
        print(f"FAIL: {name} checked {count} path(s), found {len(violations)} violation(s)")
    else:
        print(f"PASS: {name} checked {count} path(s)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect publication surfaces for private/commercial material."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("check", "git", "npm", "cargo", "tauri", "artifacts"):
        sub = subparsers.add_parser(command)
        sub.add_argument("--root", default=".", help="repository root")
        sub.add_argument("--config", default=None, help="publication-boundary.json path")
        if command in ("check", "artifacts"):
            sub.add_argument(
                "--artifact-dir",
                action="append",
                default=[],
                help="directory or file containing release/CI artifacts",
            )
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    config_path = Path(args.config) if args.config else root / "publication-boundary.json"
    try:
        config = load_config(config_path if config_path.is_file() else None)
        violations: list[str] = []
        command = args.command
        if command in ("check", "git"):
            if (root / ".git").exists():
                found, names = check_git(root, config)
                _surface_result("git", found, len(names), sink=violations)
            elif command == "git":
                raise GuardError(f"not a git repository: {root}")
            else:
                print("SKIP: git (not a git repository)")
        if command in ("check", "npm"):
            if (root / "package.json").is_file():
                found, names = check_npm(root, config)
                _surface_result("npm", found, len(names), sink=violations)
            elif command == "npm":
                raise GuardError(f"package.json not found in {root}")
            else:
                print("SKIP: npm (no package.json)")
        if command in ("check", "cargo"):
            if (root / "Cargo.toml").is_file():
                found, names = check_cargo(root, config)
                _surface_result("cargo", found, len(names), sink=violations)
            elif command == "cargo":
                raise GuardError(f"Cargo.toml not found in {root}")
            else:
                print("SKIP: cargo (no Cargo.toml)")
        if command in ("check", "tauri"):
            if (root / "src-tauri" / "tauri.conf.json").is_file():
                found, names = check_tauri(root, config)
                _surface_result("tauri", found, len(names), sink=violations)
            elif command == "tauri":
                raise GuardError(f"Tauri config not found in {root}")
            else:
                print("SKIP: tauri (no src-tauri/tauri.conf.json)")
        artifact_dirs = list(getattr(args, "artifact_dir", []))
        if command == "artifacts" and not artifact_dirs:
            raise GuardError("artifacts requires --artifact-dir")
        if command == "check" and not artifact_dirs and (root / "dist").exists():
            artifact_dirs = ["dist"]
        if command in ("check", "artifacts") and artifact_dirs:
            found, inspected, notes = check_artifacts(root, artifact_dirs, config)
            for note in notes:
                print(note)
            _surface_result("artifacts", found, len(inspected), sink=violations)
            if command == "artifacts" and not inspected:
                raise GuardError("no artifacts found")
        if violations:
            print("", file=sys.stderr)
            for violation in violations:
                print(f"ERROR: {violation}", file=sys.stderr)
            print(
                f"FAILED: {len(violations)} publication-boundary violation(s)",
                file=sys.stderr,
            )
            return 1
        print("PASS: publication boundary clean")
        return 0
    except GuardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
