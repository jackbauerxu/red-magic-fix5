import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import types
import unittest
from unittest import mock

import oneclick
from provisioning import desk_cli, desk_runtime, update_sources
from provisioning.common import SetupError, write_json, write_private


class DeskEntryTests(unittest.TestCase):
    def test_new_install_menu_and_command_paths_are_explicit(self):
        self.assertEqual(oneclick.parser().parse_args(["desk"]).action, "use")
        self.assertEqual(oneclick.parser().parse_args(["audit"]).action, "menu")
        self.assertIn("cc_desk", update_sources.DEFAULT_COMPONENTS)
        self.assertIn(update_sources.PRE_DESK_COMPONENTS, update_sources.COMPONENT_GENERATIONS)

    def test_status_does_not_install_runtime_or_create_state(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "not-there"
            args = oneclick.parser().parse_args(["desk", "--action", "status", "--state-dir", str(state)])
            with mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                    mock.patch.object(desk_cli.os, "geteuid", return_value=1000), \
                    mock.patch.object(desk_runtime, "ensure_runtime") as runtime, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(desk_cli.run(args, object()), 0)
            runtime.assert_not_called()
            self.assertFalse(state.exists())

    def test_node_unpack_rejects_escape_before_writing(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:xz") as archive:
            entry = tarfile.TarInfo("node-v" + desk_runtime.VERSION + "-linux-x64/../../escape")
            entry.size = 1
            archive.addfile(entry, io.BytesIO(b"x"))
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(SetupError):
                desk_runtime._unpack(raw.getvalue(), Path(folder), "x64")
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_existing_customer_cannot_be_silently_replaced_or_key_ignored(self):
        from integrations import cc_desk
        with tempfile.TemporaryDirectory() as folder:
            instance = Path(folder) / "instance"
            record = {"port": 17877, "public_host": "", "claude_path": "/trusted/claude"}
            current = {"audit_url": "http://127.0.0.1:17645", "ingest_token": "i" * 43,
                       "customer_id": "alice", "binding_id": "alice-fixed"}
            write_json(instance / "secrets/audit.json", current)
            write_private(instance / "secrets/anthropic.key", "old-api-fixture")
            incoming = Path(folder) / "incoming.json"
            write_json(incoming, {**current, "customer_id": "bob", "binding_id": "bob-fixed"})
            args = oneclick.parser().parse_args(["desk", "--connection", str(incoming)])
            with mock.patch.object(cc_desk, "_read", return_value=(instance, record)), self.assertRaises(SetupError):
                desk_cli._check_existing_arguments(instance, args)
            write_json(incoming, current)
            with mock.patch.object(cc_desk, "_read", return_value=(instance, record)):
                desk_cli._check_existing_arguments(instance, args)
            write_json(incoming, {**current, "ingest_token": "r" * 43})
            with mock.patch.object(cc_desk, "_read", return_value=(instance, record)), self.assertRaises(SetupError):
                desk_cli._check_existing_arguments(instance, args)

    def test_node_probe_does_not_inherit_preload_code_or_credentials(self):
        with mock.patch.object(desk_runtime.subprocess, "run", return_value=types.SimpleNamespace(
                returncode=0, stdout=("v" + desk_runtime.VERSION).encode())) as run:
            self.assertTrue(desk_runtime._probe("/trusted/node"))
        self.assertEqual(set(run.call_args.kwargs["env"]), {"PATH", "LANG"})

    def test_complete_current_source_is_accepted_by_signed_update_inventory(self):
        from provisioning import toolkit_release
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("audit_release_build_fixture", root / "packaging/build_oneclick.py")
        builder = importlib.util.module_from_spec(spec); spec.loader.exec_module(builder)
        files = {str(relative): builder.read_source(root, relative)
                 for relative in builder.source_files(root) if str(relative) != "SHA256SUMS"}
        files["SHA256SUMS"] = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n"
                                      for name, data in sorted(files.items())).encode()
        toolkit_release._inventory(files, version=oneclick.VERSION)
        self.assertFalse(toolkit_release._allowed("integrations/cc_desk/arbitrary.mjs"))
        self.assertFalse(toolkit_release._allowed("provisioning/other-requirements.txt"))

    def test_node_unpack_skips_links_and_preserves_direct_cli(self):
        raw = io.BytesIO()
        prefix = "node-v" + desk_runtime.VERSION + "-linux-x64/"
        with tarfile.open(fileobj=raw, mode="w:xz") as archive:
            for name, body in (("bin/node", b"node"), ("lib/node_modules/npm/bin/npm-cli.js", b"npm")):
                entry = tarfile.TarInfo(prefix + name); entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
            entry = tarfile.TarInfo(prefix + "bin/npm"); entry.type = tarfile.SYMTYPE
            entry.linkname = "/outside"
            archive.addfile(entry)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            desk_runtime._unpack(raw.getvalue(), root, "x64")
            self.assertFalse((root / "bin/npm").exists())
            self.assertEqual((root / "bin/node").read_bytes(), b"node")
            self.assertEqual((root / "bin/node").stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
