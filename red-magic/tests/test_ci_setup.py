"""CI generation is opt-in, bounded to its target, and never overwrites it."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cgk_ci_setup_test", ROOT / "packaging/setup_ci.py")
setup_ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup_ci)


class CISetupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cgk-ci-setup-test-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / "project"
        self.source.mkdir()
        self.target = self.source / ".github/workflows/verify.yml"

    def generated_scripts(self):
        return [textwrap.dedent(content) for content in re.findall(
            r"(?ms)^          python3 - <<'PY'\n(.*?)^          PY$", setup_ci.WORKFLOW)]

    def test_generates_only_reviewable_readable_workflow_in_selected_source(self):
        previous = os.umask(0o077)
        try:
            result = setup_ci.setup(self.source)
        finally:
            os.umask(previous)
        self.assertEqual(result, {"path": str(self.target), "status": "created"})
        self.assertEqual(self.target.read_text(), setup_ci.WORKFLOW)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.target.stat().st_nlink, 1)
        self.assertEqual(sorted(str(p.relative_to(self.source)) for p in self.source.rglob("*") if p.is_file()),
                         [".github/workflows/verify.yml"])
        self.assertFalse(any(self.target.parent.glob("*.tmp")))

    def test_identical_workflow_is_idempotent_without_touching_it(self):
        self.assertEqual(setup_ci.setup(self.source)["status"], "created")
        before = self.target.stat()
        result = setup_ci.setup(self.source)
        after = self.target.stat()
        self.assertEqual(result, {"path": str(self.target), "status": "unchanged"})
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_mode),
                         (after.st_ino, after.st_mtime_ns, after.st_mode))

    def test_conflicting_workflow_is_preserved_and_cli_prints_only_status_and_path(self):
        self.target.parent.mkdir(parents=True)
        existing = "DO_NOT_OVERWRITE_PRIVATE_SENTINEL\n"
        self.target.write_text(existing)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            code = setup_ci.main(["--source", str(self.source)])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(captured.getvalue()), {"path": str(self.target), "status": "conflict"})
        self.assertNotIn(existing.strip(), captured.getvalue())
        self.assertEqual(self.target.read_text(), existing)
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])

    def test_refuses_symlinks_at_every_source_and_destination_component(self):
        for kind in ("source", "ancestor", "github", "workflows", "file"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.base) as temporary:
                base = Path(temporary)
                source, outside = base / "project", base / "outside"
                source.mkdir()
                outside.mkdir()
                selected = source
                if kind == "source":
                    selected = base / "linked-source"
                    selected.symlink_to(source, target_is_directory=True)
                elif kind == "ancestor":
                    linked = base / "linked-parent"
                    linked.symlink_to(base, target_is_directory=True)
                    selected = linked / "project"
                elif kind == "github":
                    (source / ".github").symlink_to(outside, target_is_directory=True)
                elif kind == "workflows":
                    (source / ".github").mkdir()
                    (source / ".github/workflows").symlink_to(outside, target_is_directory=True)
                else:
                    (source / ".github/workflows").mkdir(parents=True)
                    existing = outside / "existing.yml"
                    existing.write_text(setup_ci.WORKFLOW)
                    (source / ".github/workflows/verify.yml").symlink_to(existing)
                before = {str(p.relative_to(outside)): p.read_bytes() for p in outside.rglob("*") if p.is_file()}
                result = setup_ci.setup(selected)
                self.assertEqual(result["status"], "unsafe_path")
                self.assertEqual(set(result), {"path", "status"})
                after = {str(p.relative_to(outside)): p.read_bytes() for p in outside.rglob("*") if p.is_file()}
                self.assertEqual(before, after)
                self.assertFalse(any(base.rglob("*.tmp")))

    def test_workflow_pins_tools_requires_real_gates_and_uploads_only_bounded_outputs(self):
        workflow = setup_ci.WORKFLOW
        actions = re.findall(r"uses: ([^\n ]+)", workflow)
        self.assertEqual(actions, [
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        ])
        for required in ("  push:", "  pull_request:", "  workflow_dispatch:", "contents: read",
                         "persist-credentials: false", "ubuntu-24.04", "python-version: '3.12'",
                         "playwright==1.65.1", "nginx gnupg libatomic1", "install --with-deps chromium",
                         "--only-binary=:all: --require-hashes -r provisioning/audit-requirements.txt",
                         "--index-url https://pypi.org/simple", "desk_runtime.ensure_runtime(runtime_root, managed_only=True)",
                         "'RED_MAGIC_CI_NODE='", "'RED_MAGIC_CI_NPM='", "'GITHUB_PATH'", "'CGK_TEST_DESK_BUILD_REPORT='",
                         "'packaging/validate_desk_build.py'", "'--node', os.environ['RED_MAGIC_CI_NODE']",
                         "'--npm', os.environ['RED_MAGIC_CI_NPM']",
                         "playwright.chromium.executable_path", "CGK_TEST_CHROMIUM=", "GATEWAY_TEST_NGINX=/usr/sbin/nginx",
                         'packaging/verify.py --strict --report-dir "$RUNNER_TEMP/cgk-verification"',
                         "'sudo', '--', sys.executable", "test_root_native_client_refused_before_payload",
                         "sys.path.insert(0, str(Path.cwd() / 'tests'))", "result.testsRun == 1 and not result.skipped"):
            self.assertIn(required, workflow)
        stages = ["Install verification dependencies", "Prepare fixed Desk Node runtime", "Build current pinned Desk web",
                  "Run strict verification", "Verify root cannot start", "Build verified candidate", "Upload candidate files"]
        self.assertEqual(sorted(workflow.index(stage) for stage in stages), [workflow.index(stage) for stage in stages])
        self.assertEqual(re.findall(r"          path: ([^\n]+)", workflow), [
            "${{ runner.temp }}/cgk-candidate/", "${{ runner.temp }}/cgk-verification/report.json",
            "${{ runner.temp }}/red-magic-desk-build/result.json"])
        self.assertEqual(workflow.count("retention-days: 5"), 3)
        self.assertEqual(workflow.count("if: ${{ always() }}"), 2)
        self.assertLess(workflow.index("Upload sanitized verification summary"), workflow.index("if: ${{ always() }}"))
        self.assertNotIn("tests.log", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("release_sign.py", workflow)
        self.assertNotIn("libatomic1 nodejs", workflow)
        self.assertNotIn("/home/", workflow)
        self.assertNotIn("${{ runner.temp }}/red-magic-desk-build/\n", workflow)
        self.assertNotIn("continue-on-error", workflow)

        # Execute the generated environment fragment: compiling it alone does
        # not prove that a raw template writes real line separators.
        scripts = self.generated_scripts()
        self.assertEqual(len(scripts), 4)
        browser = self.base / "chromium-fixture"
        browser.write_text("unused fixture")
        browser.chmod(0o700)
        environment = self.base / "github-env"
        api = types.ModuleType("playwright.sync_api")
        api.sync_playwright = lambda: contextlib.nullcontext(types.SimpleNamespace(
            chromium=types.SimpleNamespace(executable_path=str(browser))))
        with mock.patch.dict("sys.modules", {"playwright": types.ModuleType("playwright"), "playwright.sync_api": api}), \
                mock.patch.dict(os.environ, {"GITHUB_ENV": str(environment)}):
            exec(compile(scripts[0], "<generated-ci-environment>", "exec"), {})
        self.assertEqual(environment.read_bytes(), (
            "CGK_TEST_CHROMIUM=" + str(browser) + "\nGATEWAY_TEST_NGINX=/usr/sbin/nginx\n").encode())

        # Capture, rather than invoke, sudo; exercise the generated child gate
        # with successful, skipped, and missing-test runner results.
        with mock.patch("subprocess.run") as run:
            exec(compile(scripts[3], "<generated-root-command>", "exec"), {})
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ["sudo", "--", sys.executable, "-c"])
        child = compile(command[4], "<generated-root-check>", "exec")
        for count, skipped, expected in ((1, [], 0), (1, [("fixture", "skipped")], 1), (0, [], 1)):
            outcome = types.SimpleNamespace(testsRun=count, skipped=skipped, wasSuccessful=lambda: True)
            with self.subTest(count=count, skipped=bool(skipped)), \
                    mock.patch.object(sys, "path", list(sys.path)), \
                    mock.patch.object(unittest.defaultTestLoader, "loadTestsFromName"), \
                    mock.patch.object(unittest, "TextTestRunner") as runner, \
                    self.assertRaises(SystemExit) as exit_status:
                runner.return_value.run.return_value = outcome
                exec(child, {})
            self.assertEqual(exit_status.exception.code, expected)

    def runtime_fixture(self, runner):
        from provisioning import desk_runtime
        root = runner / "red-magic-ci-node"
        node = root / ("node-" + desk_runtime.VERSION + "-linux-x64") / "bin/node"
        npm = node.parent.parent / "lib/node_modules/npm/bin/npm-cli.js"
        for target in (node, npm):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("inert runtime fixture\n")
            target.chmod(0o700)
        return root, {"node": str(node), "npm": str(npm), "version": desk_runtime.VERSION, "managed": True}

    def test_generated_runtime_fragment_uses_managed_fixed_version_and_exports_exact_paths(self):
        runner = self.base / "runner with spaces"
        root, runtime = self.runtime_fixture(runner)
        environment, pathfile = self.base / "env", self.base / "path"
        environment.write_text("PREVIOUS=kept\n")
        with mock.patch.dict(os.environ, {"RUNNER_TEMP": str(runner), "GITHUB_ENV": str(environment), "GITHUB_PATH": str(pathfile)}), \
                mock.patch("provisioning.desk_runtime.ensure_runtime", return_value=runtime) as prepare:
            exec(compile(self.generated_scripts()[1], "<generated-fixed-runtime>", "exec"), {})
        prepare.assert_called_once_with(root, managed_only=True)
        self.assertEqual(environment.read_text(), "PREVIOUS=kept\nRED_MAGIC_CI_NODE=" + runtime["node"] + "\nRED_MAGIC_CI_NPM=" + runtime["npm"] + "\n")
        self.assertEqual(pathfile.read_text(), str(Path(runtime["node"]).parent) + "\n")
        self.assertNotIn("\\n", environment.read_text())

    def test_generated_runtime_fragment_rejects_wrong_unmanaged_or_unsafe_paths_before_export(self):
        runner = self.base / "runner"
        _, runtime = self.runtime_fixture(runner)
        environment, pathfile = self.base / "env", self.base / "path"
        environment.write_text("PREVIOUS=kept\n")
        script = compile(self.generated_scripts()[1], "<generated-fixed-runtime>", "exec")
        variants = [{**runtime, "version": "unreviewed"}, {**runtime, "managed": False},
                    {**runtime, "node": str(self.base / "outside-node")}, {**runtime, "npm": str(runner / "missing")},
                    {**runtime, "npm": str(runner / "red-magic-ci-node/bad\nENV=value")}]
        for value in variants:
            with self.subTest(variant=variants.index(value)), \
                    mock.patch.dict(os.environ, {"RUNNER_TEMP": str(runner), "GITHUB_ENV": str(environment), "GITHUB_PATH": str(pathfile)}), \
                    mock.patch("provisioning.desk_runtime.ensure_runtime", return_value=value), self.assertRaises(SystemExit):
                exec(script, {})
            self.assertEqual(environment.read_text(), "PREVIOUS=kept\n")
            self.assertFalse(pathfile.exists())

    def test_generated_build_fragment_passes_exact_runtime_and_exports_receipt_only_after_success(self):
        runner = self.base / "runner with spaces"
        _, runtime = self.runtime_fixture(runner)
        environment = self.base / "env"
        environment.write_text("PREVIOUS=kept\n")
        output = runner / "red-magic-desk-build"
        def build(arguments, *, check):
            self.assertTrue(check)
            self.assertEqual(arguments, [sys.executable, "packaging/validate_desk_build.py", "--output", str(output),
                                         "--node", runtime["node"], "--npm", runtime["npm"]])
            self.assertFalse(output.exists())
            output.mkdir(mode=0o700)
            (output / "result.json").write_text(json.dumps({"status": "passed", "build_verified_this_release": True}))
        with mock.patch.dict(os.environ, {"RUNNER_TEMP": str(runner), "GITHUB_ENV": str(environment),
                                         "RED_MAGIC_CI_NODE": runtime["node"], "RED_MAGIC_CI_NPM": runtime["npm"]}), \
                mock.patch("subprocess.run", side_effect=build) as run:
            exec(compile(self.generated_scripts()[2], "<generated-desk-build>", "exec"), {})
        self.assertEqual(run.call_count, 1)
        self.assertEqual(environment.read_text(), "PREVIOUS=kept\nCGK_TEST_DESK_BUILD_REPORT=" + str(output / "result.json") + "\n")
        self.assertFalse((self.source / "source").exists())

    def test_generated_build_fragment_does_not_publish_report_after_process_or_evidence_failure(self):
        script = compile(self.generated_scripts()[2], "<generated-desk-build>", "exec")
        for mode in ("process_failed", "missing", "failed", "not_verified", "invalid_json"):
            runner = self.base / mode
            runner.mkdir()
            environment = runner / "env"
            environment.write_text("PREVIOUS=kept\n")
            def build(arguments, *, check):
                self.assertTrue(check)
                if mode == "process_failed":
                    raise subprocess.CalledProcessError(1, arguments)
                if mode == "missing":
                    return
                output = runner / "red-magic-desk-build"
                output.mkdir(mode=0o700)
                value = ("{" if mode == "invalid_json" else json.dumps({"status": "failed" if mode == "failed" else "passed",
                         "build_verified_this_release": mode != "not_verified"}))
                (output / "result.json").write_text(value)
            with self.subTest(mode=mode), \
                    mock.patch.dict(os.environ, {"RUNNER_TEMP": str(runner), "GITHUB_ENV": str(environment),
                                                 "RED_MAGIC_CI_NODE": "/fixture/node", "RED_MAGIC_CI_NPM": "/fixture/npm-cli.js"}), \
                    mock.patch("subprocess.run", side_effect=build), \
                    self.assertRaises((SystemExit, subprocess.CalledProcessError, FileNotFoundError, json.JSONDecodeError)):
                exec(script, {})
            self.assertEqual(environment.read_text(), "PREVIOUS=kept\n")


if __name__ == "__main__":
    unittest.main()
