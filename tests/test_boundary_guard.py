"""Regression tests for scripts/boundary_guard.py."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD_PATH = ROOT / "scripts" / "boundary_guard.py"


def load_guard():
    spec = importlib.util.spec_from_file_location("boundary_guard", GUARD_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = load_guard()


def write_config(root: Path, allowlist: dict | None = None) -> Path:
    path = root / "publication-boundary.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "repository": "fixture/repo",
                "extra_deny": [],
                "allowlist": allowlist or {},
            }
        ),
        encoding="utf-8",
    )
    return path


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def init_git(root: Path) -> None:
    git(root, "init", "-q")
    git(root, "config", "user.email", "fixture@localhost")
    git(root, "config", "user.name", "Fixture")


class BoundaryGuardTests(unittest.TestCase):
    def test_default_deny_and_allow_paths(self):
        config = guard.load_config(None)
        blocked = [
            "deploy/README.md",
            "pro/checks/premium.js",
            "src/checks/pro/hardening.js",
            "internal/business.md",
            "src/client-report.js",
            "phoenix-commercial-ip/state.md",
            "dist/mts-gui-001/index.html",
            "PRO_BOARD_PRIVATE.md",
            ".env",
            "certs/server.pem",
            "id_rsa",
            "__pycache__/module.pyc",
        ]
        allowed = [
            "src/pro.js",
            "README.md",
            "scan_tools.py",
            "tests/test_scan_tools.py",
            "scripts/boundary_guard.py",
            "docs/reports/evidence-report-example.html",
        ]
        self.assertEqual(guard.validate_names("test", allowed, config), [])
        violations = guard.validate_names("test", blocked, config)
        self.assertEqual(len(violations), len(blocked))
        for path in blocked:
            self.assertTrue(
                any(path in message for message in violations),
                f"missing violation for {path}: {violations}",
            )

    def test_git_blocks_staged_and_committed_private_path(self):
        config = guard.load_config(None)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git(root)
            (root / "public.txt").write_text("ok\n", encoding="utf-8")
            (root / "internal").mkdir()
            (root / "internal" / "private.md").write_text("private\n", encoding="utf-8")
            git(root, "add", "public.txt", "internal/private.md")
            violations, names = guard.check_git(root, config)
            self.assertIn("internal/private.md", names)
            self.assertTrue(any("internal/private.md" in v for v in violations))
            # A committed private path is still caught even when nothing is staged.
            git(root, "commit", "-qm", "fixture")
            violations, _ = guard.check_git(root, config)
            self.assertTrue(any("internal/private.md" in v for v in violations))
            # Removing it from index/HEAD clears the violation.
            git(root, "rm", "-q", "internal/private.md")
            git(root, "commit", "-qm", "remove private")
            violations, _ = guard.check_git(root, config)
            self.assertEqual(violations, [])

    def test_git_blocks_untracked_nonignored_private_path(self):
        config = guard.load_config(None)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git(root)
            (root / "public.txt").write_text("ok\n", encoding="utf-8")
            git(root, "add", "public.txt")
            (root / "private").mkdir()
            (root / "private" / "customer.csv").write_text("x\n", encoding="utf-8")
            violations, names = guard.check_git(root, config)
            self.assertIn("private/customer.csv", names)
            self.assertTrue(any("private/customer.csv" in v for v in violations))

    def test_artifacts_blocks_private_members_and_enforces_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_path = write_config(
                root, {"artifacts": ["dist/*.whl", "dist/*.tar.gz"]}
            )
            config = guard.load_config(config_path)
            dist = root / "dist"
            dist.mkdir()
            with zipfile.ZipFile(dist / "clean.whl", "w") as archive:
                archive.writestr("scan_tools.py", "print('ok')\n")
                archive.writestr("mcp_tool_scanner-0.1.0.dist-info/METADATA", "Name: x\n")
            with tarfile.open(dist / "clean.tar.gz", "w:gz") as archive:
                payload = root / "payload"
                payload.mkdir()
                (payload / "README.md").write_text("ok\n", encoding="utf-8")
                archive.add(payload / "README.md", arcname="pkg-0.1.0/README.md")
            violations, inspected, notes = guard.check_artifacts(root, ["dist"], config)
            self.assertEqual(violations, [])
            self.assertEqual(inspected, ["dist/clean.tar.gz", "dist/clean.whl"])
            self.assertEqual(notes, [])
            # A private member inside a new archive fails.
            with zipfile.ZipFile(dist / "bad.whl", "w") as archive:
                archive.writestr("internal/secret.txt", "private\n")
            violations, inspected, _ = guard.check_artifacts(root, ["dist"], config)
            self.assertTrue(any("bad.whl" in v and "internal/secret.txt" in v for v in violations))
            # An outer file outside the explicit allowlist also fails.
            (dist / "unexpected.txt").write_text("not an allowed release asset\n", encoding="utf-8")
            violations, _, _ = guard.check_artifacts(root, ["dist"], config)
            self.assertTrue(any("not in explicit publication allowlist" in v for v in violations))
            # Unsafe archive paths are rejected.
            with zipfile.ZipFile(dist / "escape.whl", "w") as archive:
                archive.writestr("../escape.txt", "x\n")
            violations, _, _ = guard.check_artifacts(root, ["dist"], config)
            self.assertTrue(any("unsafe archive member path" in v for v in violations))

    @unittest.skipUnless(shutil.which("npm"), "npm is not available")
    def test_npm_pack_detects_private_member(self):
        config = guard.load_config(None)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.js").write_text("export const x = 1;\n", encoding="utf-8")
            (root / "internal").mkdir()
            (root / "internal" / "private.txt").write_text("private\n", encoding="utf-8")
            (root / "package.json").write_text(
                json.dumps({"name": "boundary-fixture", "version": "1.0.0"}),
                encoding="utf-8",
            )
            violations, names = guard.check_npm(root, config)
            self.assertIn("internal/private.txt", names)
            self.assertTrue(any("internal/private.txt" in v for v in violations))
            # Explicit package.files excludes the private file.
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "boundary-fixture",
                        "version": "1.0.0",
                        "files": ["index.js"],
                    }
                ),
                encoding="utf-8",
            )
            violations, names = guard.check_npm(root, config)
            self.assertNotIn("internal/private.txt", names)
            self.assertEqual(violations, [])

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not available")
    def test_cargo_package_detects_private_member_and_exclude_works(self):
        config = guard.load_config(None)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (root / "internal").mkdir()
            (root / "internal" / "private.txt").write_text("private\n", encoding="utf-8")
            manifest = root / "Cargo.toml"
            manifest.write_text(
                '[package]\nname = "boundary-fixture"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            violations, names = guard.check_cargo(root, config)
            self.assertIn("internal/private.txt", names)
            self.assertTrue(any("internal/private.txt" in v for v in violations))
            manifest.write_text(
                '[package]\nname = "boundary-fixture"\nversion = "0.1.0"\nedition = "2021"\nexclude = ["internal/**"]\n',
                encoding="utf-8",
            )
            violations, names = guard.check_cargo(root, config)
            self.assertNotIn("internal/private.txt", names)
            self.assertEqual(violations, [])

    def test_tauri_resources_detects_private_resource(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = guard.load_config(None)
            tauri = root / "src-tauri"
            tauri.mkdir()
            (root / "src").mkdir()
            (root / "packaging").mkdir()
            (root / "src" / "app.js").write_text("ok\n", encoding="utf-8")
            (root / "packaging" / "desktop").write_text("ok\n", encoding="utf-8")
            config_data = {
                "bundle": {
                    "resources": {
                        "../src/*.js": "src/",
                        "../packaging/desktop": "packaging/desktop",
                    },
                    "linux": {
                        "deb": {
                            "files": {
                                "/usr/share/doc/app": "../packaging/desktop"
                            }
                        }
                    },
                }
            }
            (tauri / "tauri.conf.json").write_text(json.dumps(config_data), encoding="utf-8")
            violations, names = guard.check_tauri(root, config)
            self.assertEqual(violations, [])
            self.assertIn("src/app.js", names)
            # Adding an internal resource is caught.
            (root / "internal").mkdir()
            (root / "internal" / "private.js").write_text("private\n", encoding="utf-8")
            config_data["bundle"]["resources"]["../internal/private.js"] = "internal/private.js"
            (tauri / "tauri.conf.json").write_text(json.dumps(config_data), encoding="utf-8")
            violations, names = guard.check_tauri(root, config)
            self.assertIn("internal/private.js", names)
            self.assertTrue(any("internal/private.js" in v for v in violations))

    def test_cli_exit_codes_and_messages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            init_git(root)
            (root / "public.txt").write_text("ok\n", encoding="utf-8")
            git(root, "add", "public.txt")
            clean = subprocess.run(
                [sys.executable, str(GUARD_PATH), "check", "--root", str(root)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertIn("PASS: publication boundary clean", clean.stdout)
            (root / "internal").mkdir()
            (root / "internal" / "private.md").write_text("private\n", encoding="utf-8")
            git(root, "add", "internal/private.md")
            blocked = subprocess.run(
                [sys.executable, str(GUARD_PATH), "check", "--root", str(root)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(blocked.returncode, 1)
            self.assertIn("blocked", blocked.stderr)
            self.assertIn("FAILED: 1 publication-boundary violation(s)", blocked.stderr)
            invalid = subprocess.run(
                [sys.executable, str(GUARD_PATH), "git", "--root", tmp + "-missing"],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(invalid.returncode, 2)
            self.assertIn("ERROR:", invalid.stderr)


if __name__ == "__main__":
    unittest.main()
