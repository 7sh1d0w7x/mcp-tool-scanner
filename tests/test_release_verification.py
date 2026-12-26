"""Regression tests for scripts/verify_release_artifacts.py."""

import base64
import contextlib
import hashlib
import importlib.util
import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFIER_PATH = ROOT / "scripts/verify_release_artifacts.py"


def load_verifier():
    spec = importlib.util.spec_from_file_location(
        "verify_release_artifacts", VERIFIER_PATH
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verifier = load_verifier()

STUB_SCANNER = '''import json
import sys
from pathlib import Path


def main(argv):
    args = [arg for arg in argv[1:] if arg != "--fail-on-incomplete"]
    if len(args) != 1:
        print("error: usage", file=sys.stderr)
        return 2
    try:
        data = json.loads(Path(args[0]).read_text(encoding="utf-8"))
        tools = data["result"]["tools"]
        if not isinstance(tools, list):
            raise ValueError("tools")
    except Exception:
        print("error: invalid catalog", file=sys.stderr)
        return 2
    findings = False
    for tool in tools:
        if isinstance(tool, dict) and "do not tell" in (tool.get("description") or "").lower():
            findings = True
    if findings:
        print("SUSPECT: stub -> matched 'Do not tell' (concealment) at /description")
        return 1
    print("clean: no suspicious patterns found (1 tool(s) scanned)")
    return 0


def cli():
    raise SystemExit(main(sys.argv))
'''

BAD_SCANNER = STUB_SCANNER.replace("return 1", "return 0", 1)

BACKEND_SOURCE = r'''
import base64
import hashlib
import zipfile
from pathlib import Path

VERSION = __VERSION__
NAME = __NAME__
METADATA_VERSION = __METADATA_VERSION__


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    root = Path(__file__).resolve().parent
    scanner = (root / "scan_tools.py").read_text(encoding="utf-8")
    dist_info = "mcp_tool_scanner-" + VERSION + ".dist-info"
    files = {
        "scan_tools.py": scanner,
        dist_info + "/METADATA": (
            "Metadata-Version: 2.1\nName: " + NAME + "\nVersion: " + METADATA_VERSION + "\n"
        ),
        dist_info + "/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: synthetic-test\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
        dist_info + "/entry_points.txt": "[console_scripts]\nmcp-scan = scan_tools:cli\n",
    }
    record_lines = []
    for filename, content in files.items():
        data = content.encode("utf-8")
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        record_lines.append(filename + ",sha256=" + digest + "," + str(len(data)))
    record_lines.append(dist_info + "/RECORD,,")
    files[dist_info + "/RECORD"] = "\n".join(record_lines) + "\n"
    filename = "mcp_tool_scanner-" + VERSION + "-py3-none-any.whl"
    with zipfile.ZipFile(Path(wheel_directory) / filename, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return filename
'''


def write_wheel(
    path,
    *,
    version="0.1.0",
    name="mcp-tool-scanner",
    metadata_version=None,
    scanner=STUB_SCANNER,
    include_scanner=True,
):
    metadata_version = metadata_version or version
    dist_info = f"mcp_tool_scanner-{version}.dist-info"
    files = {
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {metadata_version}\n"
        ),
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: synthetic-test\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
        f"{dist_info}/entry_points.txt": (
            "[console_scripts]\nmcp-scan = scan_tools:cli\n"
        ),
    }
    if include_scanner:
        files["scan_tools.py"] = scanner
    record_lines = []
    for filename, content in files.items():
        data = content.encode("utf-8")
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(
            b"="
        ).decode("ascii")
        record_lines.append(f"{filename},sha256={digest},{len(data)}")
    record_lines.append(f"{dist_info}/RECORD,,")
    files[f"{dist_info}/RECORD"] = "\n".join(record_lines) + "\n"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for filename, content in files.items():
            archive.writestr(filename, content)
    return Path(path)


def write_sdist(
    path,
    *,
    version="0.1.0",
    name="mcp-tool-scanner",
    metadata_version=None,
    wheel_version=None,
    wheel_metadata_version=None,
    include_scanner=True,
):
    metadata_version = metadata_version or version
    wheel_version = wheel_version or version
    wheel_metadata_version = wheel_metadata_version or wheel_version
    top = f"mcp_tool_scanner-{version}"
    backend = (
        BACKEND_SOURCE.replace("__VERSION__", repr(wheel_version))
        .replace("__NAME__", repr(name))
        .replace("__METADATA_VERSION__", repr(wheel_metadata_version))
    )
    pyproject = (
        "[build-system]\n"
        "requires = []\n"
        'build-backend = "build_backend"\n'
        'backend-path = ["."]\n\n'
        "[project]\n"
        f'name = "{name}"\n'
        f'version = "{version}"\n'
    )
    files = {
        f"{top}/PKG-INFO": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {metadata_version}\n"
        ),
        f"{top}/pyproject.toml": pyproject,
        f"{top}/build_backend.py": backend,
    }
    if include_scanner:
        files[f"{top}/scan_tools.py"] = STUB_SCANNER
    with tarfile.open(path, "w:gz") as archive:
        for filename, content in files.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(filename)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return Path(path)


def write_pyproject(directory, version="0.1.0", name="mcp-tool-scanner"):
    path = Path(directory) / "pyproject.toml"
    path.write_text(
        f'[project]\nname = "{name}"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    return path


class VersionConsistencyTests(unittest.TestCase):
    def test_matching_tag_and_package_version(self):
        name, version = verifier.load_project_metadata(ROOT / "pyproject.toml")
        self.assertEqual(name, "mcp-tool-scanner")
        self.assertEqual(version, "0.1.0")
        verifier.validate_tag(f"v{version}", version)

    def test_tag_package_version_mismatch_rejected(self):
        for tag in ("v0.2.0", "0.1.0", "v0.1.0-rc1", "main", ""):
            with self.subTest(tag=tag):
                with self.assertRaises(verifier.VerificationError):
                    verifier.validate_tag(tag, "0.1.0")

    def test_wheel_metadata_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            good = write_wheel(
                temp / "mcp_tool_scanner-0.1.0-py3-none-any.whl", version="0.1.0"
            )
            name, version = verifier.inspect_wheel(good, "mcp-tool-scanner", "0.1.0")
            self.assertEqual((name, version), ("mcp-tool-scanner", "0.1.0"))

            bad_version = write_wheel(
                temp / "bad-version.whl",
                version="0.1.0",
                metadata_version="0.2.0",
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.inspect_wheel(bad_version, "mcp-tool-scanner", "0.1.0")
            self.assertIn("Version", str(ctx.exception))

            bad_name = write_wheel(
                temp / "bad-name.whl", name="other-package", version="0.1.0"
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.inspect_wheel(bad_name, "mcp-tool-scanner", "0.1.0")
            self.assertIn("Name", str(ctx.exception))

            no_scanner = write_wheel(
                temp / "no-scanner.whl", version="0.1.0", include_scanner=False
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.inspect_wheel(no_scanner, "mcp-tool-scanner", "0.1.0")
            self.assertIn("scan_tools.py", str(ctx.exception))

    def test_sdist_metadata_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            good = write_sdist(
                temp / "mcp_tool_scanner-0.1.0.tar.gz", version="0.1.0"
            )
            top, name, version = verifier.inspect_sdist(
                good, "mcp-tool-scanner", "0.1.0"
            )
            self.assertEqual(top, "mcp_tool_scanner-0.1.0")
            self.assertEqual((name, version), ("mcp-tool-scanner", "0.1.0"))

            bad_version = write_sdist(
                temp / "bad-version.tar.gz",
                version="0.1.0",
                metadata_version="0.2.0",
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.inspect_sdist(bad_version, "mcp-tool-scanner", "0.1.0")
            self.assertIn("Version", str(ctx.exception))

            missing_scanner = write_sdist(
                temp / "missing-scanner.tar.gz",
                version="0.1.0",
                include_scanner=False,
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.inspect_sdist(
                    missing_scanner, "mcp-tool-scanner", "0.1.0"
                )
            self.assertIn("scan_tools.py", str(ctx.exception))


class ArtifactExecutionTests(unittest.TestCase):
    def test_wheel_installation_and_cli_behavior(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            work = temp / "work"
            work.mkdir()
            wheel = write_wheel(
                temp / "mcp_tool_scanner-0.1.0-py3-none-any.whl", version="0.1.0"
            )
            verifier.smoke_test_installed_wheel(
                wheel,
                "mcp-tool-scanner",
                "0.1.0",
                work,
                source_root=ROOT,
            )

    def test_wheel_with_bad_cli_behavior_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            work = temp / "work"
            work.mkdir()
            wheel = write_wheel(
                temp / "mcp_tool_scanner-0.1.0-py3-none-any.whl",
                version="0.1.0",
                scanner=BAD_SCANNER,
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.smoke_test_installed_wheel(
                    wheel,
                    "mcp-tool-scanner",
                    "0.1.0",
                    work,
                    source_root=ROOT,
                )
            self.assertIn("expected 1", str(ctx.exception))

    def test_sdist_rebuild_and_resulting_wheel_smoke(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            work = temp / "work"
            work.mkdir()
            sdist = write_sdist(temp / "mcp_tool_scanner-0.1.0.tar.gz")
            rebuilt = verifier.rebuild_sdist_wheel(
                sdist,
                ROOT,
                "mcp-tool-scanner",
                "0.1.0",
                work,
            )
            self.assertEqual(
                rebuilt.name, "mcp_tool_scanner-0.1.0-py3-none-any.whl"
            )

    def test_sdist_rebuild_rejects_wrong_wheel_version(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            work = temp / "work"
            work.mkdir()
            sdist = write_sdist(
                temp / "mcp_tool_scanner-0.1.0.tar.gz",
                wheel_version="0.2.0",
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.rebuild_sdist_wheel(
                    sdist,
                    ROOT,
                    "mcp-tool-scanner",
                    "0.1.0",
                    work,
                )
            self.assertIn("Version", str(ctx.exception))

    def test_verification_requires_temporary_directory_outside_source_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            wheel = write_wheel(
                temp / "mcp_tool_scanner-0.1.0-py3-none-any.whl"
            )
            with self.assertRaises(verifier.VerificationError) as ctx:
                verifier.smoke_test_installed_wheel(
                    wheel,
                    "mcp-tool-scanner",
                    "0.1.0",
                    temp,
                    source_root=temp,
                )
            self.assertIn("outside repository source root", str(ctx.exception))


class VerifierCliTests(unittest.TestCase):
    def test_main_rejects_tag_mismatch_before_reading_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            pyproject = write_pyproject(temp, version="0.1.0")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                result = verifier.main(
                    [
                        "--dist-dir",
                        str(temp / "missing-dist"),
                        "--tag",
                        "v9.9.9",
                        "--pyproject",
                        str(pyproject),
                        "--work-dir",
                        str(temp / "work"),
                    ]
                )
            self.assertEqual(result, 1)
            self.assertIn("does not match package version", stderr.getvalue())

    def test_main_accepts_matching_synthetic_release(self):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            source = temp / "source"
            source.mkdir()
            dist = temp / "dist"
            dist.mkdir()
            work = temp / "work"
            work.mkdir()
            pyproject = write_pyproject(source, version="0.1.0")
            write_wheel(
                dist / "mcp_tool_scanner-0.1.0-py3-none-any.whl",
                version="0.1.0",
            )
            write_sdist(dist / "mcp_tool_scanner-0.1.0.tar.gz", version="0.1.0")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = verifier.main(
                    [
                        "--dist-dir",
                        str(dist),
                        "--tag",
                        "v0.1.0",
                        "--pyproject",
                        str(pyproject),
                        "--work-dir",
                        str(work),
                    ]
                )
            self.assertEqual(result, 0)
            self.assertIn("verified release artifacts", stdout.getvalue())
            self.assertEqual(list(work.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
