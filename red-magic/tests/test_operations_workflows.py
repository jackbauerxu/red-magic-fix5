"""Real subprocess and private-journal tests for typed GUI workflows.

The executable is a tiny, manifest-verified local fixture. It never installs,
contacts an external service, or invokes a model. The production process runner,
private input files, source verifier, preview binding and journal are exercised.
"""
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
import uuid
from unittest import mock

from provisioning import operations_workflows as workflows
from provisioning.common import write_json


def make_toolkit(root):
    """Build an independent, correctly hashed executable test toolkit."""
    toolkit = root / "fixture-toolkit"
    toolkit.mkdir(mode=0o700)
    capture, policy = root / "child-observations.jsonl", root / "child-policy.json"
    source = r'''
import hashlib,json,os,stat,sys,time
from pathlib import Path
capture=Path(__CAPTURE__)
policy=json.loads(Path(__POLICY__).read_text())
flags={}
for index,value in enumerate(sys.argv):
    if value in ('--passphrase-file','--api-key-file','--connection','--review-file','--config-file','--projects-file'):
        flags[value]=sys.argv[index+1]
values={key:Path(value).read_text() for key,value in flags.items()}
observed={'argv':sys.argv,'inputs':{
    key:{'path':value,'sha256':hashlib.sha256(Path(value).read_bytes()).hexdigest(),
         'mode':stat.S_IMODE(Path(value).stat().st_mode),
         'parent_mode':stat.S_IMODE(Path(value).parent.stat().st_mode)}
    for key,value in flags.items()},
    'ambient_secret_present':any(key in os.environ for key in ('ANTHROPIC_API_KEY','OPENAI_API_KEY','AWS_SECRET_ACCESS_KEY','RED_MAGIC_TEST_PRIVATE'))}
proc=Path('/proc/self/cmdline')
if proc.exists(): observed['process_argv']=proc.read_bytes().decode().split('\0')
fd=os.open(capture,os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
with os.fdopen(fd,'a') as stream: stream.write(json.dumps(observed)+'\n')
kind=policy.get('kind','normal')
if kind=='echo-secret':
    print(json.dumps({'status':'ready','observation':values[policy['flag']]}))
elif kind=='echo-json-value':
    value=json.loads(values[policy['flag']])
    for component in policy['path']: value=value[component]
    print(json.dumps({'status':'ready','observation':value}))
elif kind=='oversize':
    print('x'*100000,flush=True)
    time.sleep(5)
elif kind=='sleep':
    time.sleep(5)
else:
    print(json.dumps({'status':'ready','scope':'synthetic_local_fixture','model_called':False,
                      'password':'REJECT_THIS_OUTPUT_FIELD','api_key':'REJECT_THIS_OUTPUT_FIELD'}))
sys.exit(policy.get('exit_code',0))
'''.replace("__CAPTURE__", repr(str(capture))).replace("__POLICY__", repr(str(policy)))
    files = {"oneclick.py": source, "gateway.py": "# test fixture\n",
             "install.sh": "#!/bin/sh\nexit 0\n", "bootstrap.sh": "#!/bin/sh\nexit 0\n"}
    for name, text in files.items():
        (toolkit / name).write_text(text)
        (toolkit / name).chmod(0o600)
    (toolkit / "SHA256SUMS").write_text("".join(
        hashlib.sha256((toolkit / name).read_bytes()).hexdigest() + "  " + name + "\n"
        for name in sorted(files)))
    (toolkit / "SHA256SUMS").chmod(0o600)
    write_json(policy, {"kind": "normal"})
    return toolkit, capture, policy


def observations(capture):
    return [json.loads(line) for line in capture.read_text().splitlines()] if capture.exists() else []


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)


class OperationsWorkflowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "audit"
        self.target.mkdir(mode=0o700)
        self.desk = self.root / "desk"
        self.desk.mkdir(mode=0o700)
        self.journal = self.root / "workflow-journal"
        self.toolkit, self.capture, self.policy = make_toolkit(self.root)
        self.selected = {"audit": self.target, "desk": self.desk,
                         "personal_acceptance": None, "desk_acceptance": None}
        self.controller = workflows.Controller(self.selected, self.journal)
        self.guard = mock.Mock()
        self.resolver = mock.Mock(return_value=self.toolkit)

    def apply(self, preview, identifier=None, **kwargs):
        return self.controller.apply(preview, identifier or str(uuid.uuid4()),
                                     toolkit_resolver=self.resolver, guard=self.guard, **kwargs)

    def backup_preview(self, passphrase="synthetic-private-passphrase-123"):
        return self.controller.preview("audit-backup", {
            "backup_file": str(self.root / "fresh-central-backup.rma"), "passphrase": passphrase})

    def assert_no_private_value(self, result, secret):
        self.assertFalse(any(secret in value for value in strings(result)),
                         "submitted private value appeared in public workflow output")
        for file in self.journal.glob("*.json"):
            self.assertFalse(any(secret in value for value in strings(json.loads(file.read_text()))),
                             "submitted private value appeared in persistent workflow receipt")

    def test_catalog_preview_and_missing_history_are_read_only(self):
        before = {str(file.relative_to(self.root)) for file in self.root.rglob("*")}
        catalog = self.controller.catalog()
        preview = self.backup_preview()
        history = self.controller.history()
        self.assertFalse(self.journal.exists())
        self.assertEqual(before, {str(file.relative_to(self.root)) for file in self.root.rglob("*")})
        self.assertTrue(catalog["workflows"])
        self.assertEqual(history["operations"], [])
        self.assertNotIn(preview.values["passphrase"], json.dumps(preview.summary))
        self.resolver.assert_not_called()
        self.assertFalse(self.capture.exists())

    def test_real_child_receives_private_files_not_password_or_api_key_argv(self):
        connection = json.dumps({"kind": "fixture", "token": "SYNTHETIC-CONNECTION-TOKEN-12345"})
        key = "SYNTHETIC-API-KEY-12345678"
        preview = self.controller.preview("desk-prepare", {"connection": connection, "api_key": key})
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "ambient-one", "OPENAI_API_KEY": "ambient-two",
                                        "AWS_SECRET_ACCESS_KEY": "ambient-three", "RED_MAGIC_TEST_PRIVATE": "ambient-four"}):
            result = self.apply(preview)
        self.assertEqual(result["state"], "succeeded", result)
        record, = observations(self.capture)
        self.assertFalse(record["ambient_secret_present"])
        for secret in (connection, key, "SYNTHETIC-CONNECTION-TOKEN-12345"):
            self.assertNotIn(secret, json.dumps(record))
            self.assert_no_private_value(result, secret)
        for flag, secret in (("--connection", connection), ("--api-key-file", key)):
            item = record["inputs"][flag]
            self.assertEqual(item["sha256"], hashlib.sha256(secret.encode()).hexdigest())
            self.assertEqual((item["mode"], item["parent_mode"]), (0o600, 0o700))
            self.assertFalse(Path(item["path"]).exists())
            self.assertIn(item["path"], record["argv"])
        self.assertFalse(list(self.journal.glob(".workflow-input-*")))
        if result["details"] is not None:
            self.assertNotIn("password", result["details"])
            self.assertNotIn("api_key", result["details"])
        self.assertFalse(result["raw_output_saved"])
        self.assertFalse(result["automatic_replay"])

    def test_real_child_passphrase_roundtrip_and_files_are_removed(self):
        preview = self.backup_preview()
        result = self.apply(preview)
        self.assertEqual(result["state"], "succeeded")
        record, = observations(self.capture)
        item = record["inputs"]["--passphrase-file"]
        self.assertEqual(item["sha256"], hashlib.sha256(preview.values["passphrase"].encode()).hexdigest())
        self.assertNotIn(preview.values["passphrase"], json.dumps(record))
        self.assertFalse(Path(item["path"]).exists())
        self.assert_no_private_value(result, preview.values["passphrase"])

    def test_private_json_subvalues_cannot_enter_public_or_persistent_details(self):
        secret = "SYNTHETIC-SUBVALUE-PRIVATE-12345"
        document = json.dumps({"provider": {"data": secret}, "enabled": True})
        write_json(self.policy, {"kind": "echo-json-value", "flag": "--review-file", "path": ["provider", "data"]})
        preview = self.controller.preview("audit-review-configure", {"review_config": document})
        result = self.apply(preview)
        self.assertEqual(len(observations(self.capture)), 1)
        self.assert_no_private_value(result, secret)
        self.assertEqual(result["details"]["status"], "ready")
        self.assertIsNone(result["details"]["observation"])

    def test_migration_metadata_survives_private_project_redaction(self):
        name, directory = "private-project-name", "/private/project/directory"
        long_value = "private-untruncated-" + "x" * 3000
        raw = json.dumps({"status": "encrypted", "counts": {"projects": 1},
            "projects": [{"name": name, "path": directory}], name: "hidden key",
            "long_observation": long_value, "api_key": "never-echo"}).encode()
        value = workflows._safe_details(raw, [name, directory, long_value])
        self.assertEqual(value["status"], "encrypted")
        self.assertEqual(value["counts"], {"projects": 1})
        self.assertEqual(value["projects"], [{"name": None, "path": None}])
        self.assertIsNone(value["long_observation"])
        self.assertNotIn(name, value)
        self.assertNotIn("api_key", value)

    def test_json_escaped_password_cannot_enter_public_or_persistent_details(self):
        for secret in ('SYNTHETIC-QUOTE-"-PRIVATE-12345', "SYNTHETIC-SLASH-\\-PRIVATE-12345"):
            with self.subTest(escape=secret[10:16]):
                write_json(self.policy, {"kind": "echo-secret", "flag": "--passphrase-file"})
                result = self.apply(self.backup_preview(secret))
                self.assert_no_private_value(result, secret)

    def test_same_operation_identifier_is_never_executed_twice_after_reopen(self):
        preview, identifier = self.backup_preview(), str(uuid.uuid4())
        first = self.apply(preview, identifier)
        self.assertEqual(self.apply(preview, identifier), first)
        reopened = workflows.Controller(self.selected, self.journal)
        self.assertEqual(reopened.lookup(identifier), first)
        again = reopened.apply(preview, identifier, toolkit_resolver=self.resolver, guard=self.guard)
        self.assertEqual(again, first)
        self.assertEqual(len(observations(self.capture)), 1)
        self.assertEqual(self.resolver.call_count, 1)

    def test_different_preview_cannot_reuse_an_existing_identifier(self):
        identifier = str(uuid.uuid4())
        self.apply(self.backup_preview(), identifier)
        with self.assertRaises(workflows.WorkflowError) as caught:
            self.apply(self.backup_preview("different-private-passphrase-5678"), identifier)
        self.assertEqual(caught.exception.reason, "conflict")
        self.assertEqual(len(observations(self.capture)), 1)

    def test_running_receipt_after_interruption_is_unknown_and_never_replayed(self):
        preview, identifier = self.backup_preview(), str(uuid.uuid4())
        self.apply(preview, identifier)
        file = self.journal / (identifier + ".json")
        row = json.loads(file.read_text())
        row["state"] = "running"
        write_json(file, row)
        before = file.read_bytes()
        found = self.controller.lookup(identifier)
        self.assertEqual(found["state"], "unknown")
        self.assertEqual(file.read_bytes(), before, "read-only history must not rewrite receipts")
        result = self.apply(preview, identifier)
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(len(observations(self.capture)), 1)

    def test_changed_target_expired_preview_and_invalid_input_do_not_execute(self):
        preview = self.backup_preview()
        write_json(self.target / "installation.json", {"changed": True})
        with self.assertRaises(workflows.WorkflowError) as caught:
            self.apply(preview)
        self.assertEqual(caught.exception.reason, "target_changed")
        with self.assertRaises(workflows.WorkflowError) as caught:
            self.apply(dataclasses.replace(self.backup_preview(), created=-10000))
        self.assertEqual(caught.exception.reason, "expired")
        for values in ({"passphrase": "short", "backup_file": str(self.root / "new.rma")},
                       {"passphrase": "long-private-value-1234", "backup_file": str(self.root / "new.rma"), "command": "sh"}):
            with self.assertRaises(workflows.WorkflowError):
                self.controller.preview("audit-backup", values)
        self.assertFalse(self.capture.exists())
        self.assertFalse(self.journal.exists())

    def test_source_tamper_fails_closed_without_child_or_sensitive_output(self):
        preview = self.backup_preview()
        (self.toolkit / "oneclick.py").write_text("raise RuntimeError('should never execute')\n")
        result = self.apply(preview)
        self.assertEqual(result["state"], "failed")
        self.assertFalse(self.capture.exists())
        self.assert_no_private_value(result, preview.values["passphrase"])

    def test_child_exit_ten_remains_partial_and_does_not_become_success(self):
        write_json(self.policy, {"kind": "normal", "exit_code": 10})
        result = self.apply(self.backup_preview())
        self.assertEqual(result["state"], "partial")
        self.assertEqual(result["reason"], "action_required")
        self.assertEqual(result["exit_code"], 10)

    def test_runtime_archive_binds_native_state_and_never_exposes_ticket(self):
        evidence = {"preview_digest": "a" * 64, "transaction_id": "1" * 32,
                    "role": "audit", "phase": "complete", "location": "active",
                    "retained_bytes": 128, "retained_file_count": 2,
                    "ticket": "SYNTHETIC-PRIVATE-TICKET-MUST-NOT-ESCAPE"}
        with mock.patch("provisioning.runtime_upgrade_history.inspect_preview", return_value=evidence) as inspect:
            preview = self.controller.preview("audit-runtime-archive", {"transaction": "1" * 32})
            self.assertEqual(preview.state_binding, "a" * 64)
            self.assertNotIn("ticket", preview.summary["native_evidence"])
            result = self.apply(preview)
            self.assertEqual(result["state"], "succeeded", result)
            argv = observations(self.capture)[0]["argv"]
            self.assertEqual(argv[argv.index("--expected-preview") + 1], "a" * 64)
            self.assertEqual(argv[argv.index("--scope") + 1], "audit")
            self.assertGreaterEqual(inspect.call_count, 2)
            inspect.side_effect = RuntimeError("existing receipt must not re-run native preview")
            self.assertEqual(self.apply(preview, result["operation_id"]), result)
        self.assertEqual(len(observations(self.capture)), 1)
        self.assert_no_private_value(result, evidence["ticket"])

    def test_runtime_archive_changed_native_state_prevents_real_child(self):
        with mock.patch("provisioning.runtime_upgrade_history.inspect_preview", return_value={"preview_digest": "a" * 64}) as inspect:
            preview = self.controller.preview("desk-runtime-archive", {"transaction": "1" * 32})
            inspect.return_value = {"preview_digest": "b" * 64}
            with self.assertRaises(workflows.WorkflowError) as caught:
                self.apply(preview)
            self.assertEqual(caught.exception.reason, "target_changed")
        self.assertFalse(self.capture.exists())
        self.assertFalse(list(self.journal.glob("*.json")))

    def test_cutover_uses_native_preview_and_validates_original_identifier(self):
        evidence = {"preview_id": "c" * 64, "status": "ready", "scope": "audit_center_only",
                    "live_desk_migrated": False, "customers_require_reregistration": True,
                    "private_endpoint": "SYNTHETIC-PRIVATE-ENDPOINT"}
        with mock.patch("provisioning.migration_cutover.preview", return_value=evidence):
            preview = self.controller.preview("migration-cutover-apply", {})
            self.assertFalse(preview.summary["native_evidence"]["live_desk_migrated"])
            self.assertNotIn("private_endpoint", preview.summary["native_evidence"])
            result = self.apply(preview)
        self.assertEqual(result["state"], "succeeded", result)
        argv = observations(self.capture)[0]["argv"]
        self.assertIn("migration-cutover", argv)
        self.assertEqual(argv[argv.index("--expected-preview") + 1], "c" * 64)
        original = "cutover-" + "1" * 32
        for action in ("status", "resume", "rollback"):
            valid = self.controller.preview("migration-cutover-" + action, {"operation_id": original})
            self.assertEqual(valid.values["operation_id"], original)
            for invalid in ("; echo unsafe", "cutover-" + "1" * 31, str(uuid.uuid4())):
                with self.assertRaises(workflows.WorkflowError):
                    self.controller.preview("migration-cutover-" + action, {"operation_id": invalid})
        current = self.controller.preview("migration-cutover-status", {})
        self.assertEqual(current.values, {})

    def test_real_process_output_limit_and_timeout_remove_private_inputs(self):
        for kind, limits, reason in (("oversize", {"MAX_OUTPUT": 4096}, "output_limit"),
                                     ("sleep", {"TIMEOUT": 0.05}, "timeout")):
            with self.subTest(kind=kind):
                write_json(self.policy, {"kind": kind})
                with mock.patch.multiple(workflows, **limits):
                    result = self.apply(self.backup_preview())
                self.assertEqual(result["state"], "failed", result)
                self.assertEqual(result["reason"], reason)
                self.assertFalse(list(self.journal.glob(".workflow-input-*")))


if __name__ == "__main__":
    unittest.main()
