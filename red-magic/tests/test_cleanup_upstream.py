"""Run the unmodified upstream regression suite inside a disposable home.

The vendored tests supply their own temporary homes and CLI mocks. This outer
guard also forbids any accidental subprocess: no real CLI, Keychain or network
command can run during the root regression suite.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "red_magic_vendored_cleanup_tests",
    ROOT / "integrations/claude_cleanup/upstream_tests/test_claude_cleanup.py")
_upstream = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_upstream)


class _IsolatedUpstreamSuite(unittest.TestSuite):
    def run(self, result, debug=False):
        with tempfile.TemporaryDirectory(prefix="red-magic-cleanup-upstream-") as directory:
            with mock.patch.dict(os.environ, {"HOME": directory}), \
                 mock.patch.object(Path, "home", return_value=Path(directory)), \
                 mock.patch.object(_upstream.cleanup.subprocess, "run", side_effect=AssertionError(
                     "Upstream cleanup tests must mock all external commands")):
                return super().run(result, debug=debug)


def load_tests(loader, tests, pattern):
    return _IsolatedUpstreamSuite([loader.loadTestsFromModule(_upstream)])


if __name__ == "__main__":
    unittest.main()
