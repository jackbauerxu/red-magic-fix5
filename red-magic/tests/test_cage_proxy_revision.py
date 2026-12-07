"""Explicit proxy revisions reuse Cage's receipt and never recreate a guest."""
import copy
import json
from unittest import mock
import unittest

from provisioning import cage_setup as setup
try:
    from tests.test_cage_setup import FakeAgent, LocalFixture, NODE, PROXY
except ModuleNotFoundError:
    from test_cage_setup import FakeAgent, LocalFixture, NODE, PROXY


REVISION = "1234567890abcdef"
NEXT_REVISION = "abcdef1234567890"


class RevisionAgent(FakeAgent):
    def apply(self, operation, payload):
        if operation == "proxy.import":
            # The real pinned API appends a new source and generates new node
            # IDs; it does not replace an old source with the same display name.
            sequence = len(self.proxy["sources"]) + 1
            self.proxy["sources"].append({
                "name": payload["name"], "id": f"source{sequence}",
                "nodes": [{"id": f"{sequence:016x}", "name": f"Imported {sequence}", "type": "socks5"}],
            })
        else:
            super().apply(operation, payload)


class ProxyRevisionTests(LocalFixture):
    def setUp(self):
        super().setUp()
        self.write_config()
        self.agent = RevisionAgent()
        self.agent.account.update(exists=True, unlocked=True, username="alice")
        self.agent.proxy.update(
            sources=[{"name": "existing-source", "id": "existing-source-id",
                      "nodes": [{"id": NODE, "name": "Previous exit", "type": "socks5"}]}],
            selected=NODE, active=True, network_open=True,
        )
        self.agent.status.update(ready=True, vm_running=True)
        self.agent.options["fresh"] = False
        self.agent.initialization.update(required=False, prepared=True)
        self.assertEqual(self.prepare()["status"], "ready")
        self.old_name = self.receipt()["source_name"]
        self.agent.proxy["sources"][0]["name"] = self.old_name
        self.old_source = copy.deepcopy(self.agent.proxy["sources"][0])
        self.agent.calls.clear()

    def prepare(self, **kwargs):
        with mock.patch.object(setup, "_agent", side_effect=self.agent):
            return setup.prepare_profile(self.binary, self.config, state_dir=self.state, **kwargs)

    def receipt_file(self):
        return next(self.state.glob("cage-profile-*.json"))

    def receipt(self):
        return json.loads(self.receipt_file().read_text())

    def update_receipt(self, **changes):
        value = self.receipt()
        value.update(changes)
        setup._save(self.receipt_file(), value)

    def revise(self, **kwargs):
        values = {"proxy_revision": REVISION, "proxy": {"content": PROXY},
                  "force_node_selection": True}
        values.update(kwargs)
        return self.prepare(**values)

    def assert_preserved_guest(self):
        self.assertEqual(self.agent.proxy["sources"][0], self.old_source)
        self.assertEqual(self.agent.count("environment.start"), 0)
        self.assertEqual(self.agent.count("environment.stop"), 0)
        self.assertEqual(self.agent.count("proxy.delete"), 0)
        self.assertEqual(self.agent.count("proxy.stop"), 0)
        self.assertEqual(self.agent.count("network.pause"), 0)

    def test_revision_imports_new_source_then_selects_without_recreating_guest(self):
        config_before = self.config.read_bytes()
        result = self.revise()
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertEqual(result["nodes"], [{"id": "0000000000000002", "name": "Imported 2"}])
        self.assertEqual(self.receipt()["source_name"], "gateway-kit-" + REVISION)
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assertEqual(self.agent.proxy["selected"], NODE)
        self.assertTrue(self.receipt()["ready"])
        self.assertFalse(self.receipt()["created_environment"])
        result = self.revise(selected_node_id=result["nodes"][0]["id"])
        self.assertEqual(result["status"], "ready")
        self.assertEqual(self.agent.proxy["selected"], "0000000000000002")
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assertEqual(self.config.read_bytes(), config_before)
        self.assertEqual(self.agent.count("network.check"), 0)
        self.assert_preserved_guest()
        self.assertNotIn("private-node-secret", self.receipt_file().read_text())

    def test_same_revision_is_idempotent_before_and_after_selection(self):
        first = self.revise()
        again = self.revise()
        self.assertEqual(first["nodes"], again["nodes"])
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assertEqual(len(self.agent.proxy["sources"]), 2)
        self.assertEqual(self.revise(selected_node_id=first["nodes"][0]["id"])["status"], "ready")
        result = self.prepare(proxy_revision=REVISION)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assert_preserved_guest()

    def test_next_explicit_revision_appends_source_and_preserves_previous_two(self):
        first = self.revise()
        self.revise(selected_node_id=first["nodes"][0]["id"])
        previous_sources = copy.deepcopy(self.agent.proxy["sources"])
        result = self.revise(proxy_revision=NEXT_REVISION)
        self.assertEqual(result["nodes"], [{"id": "0000000000000003", "name": "Imported 3"}])
        self.assertEqual(self.agent.proxy["sources"][:2], previous_sources)
        self.assertEqual(self.agent.count("proxy.import"), 2)
        self.assertEqual(self.agent.count("environment.start"), 0)

    def test_invalid_revision_and_force_flag_fail_before_agent_calls(self):
        for revision in ("", "a" * 15, "a" * 17, "A" * 16, 123, True, "secret value"):
            with self.subTest(revision=revision), self.assertRaises(setup.CageSetupError):
                self.revise(proxy_revision=revision)
        with self.assertRaises(setup.CageSetupError):
            self.prepare(force_node_selection="true")
        self.assertEqual(self.agent.calls, [])
        self.assertEqual(self.receipt()["source_name"], self.old_name)

    def test_new_revision_requires_explicit_valid_content(self):
        for proxy in (None, {"url": "https://private.invalid/subscription"}, {},
                      {"content": ""}, {"content": 123}, {"content": "bad\ud800text"},
                      {"content": PROXY, "url": "https://private.invalid"}):
            with self.subTest(proxy=proxy), self.assertRaises(setup.CageSetupError):
                self.revise(proxy=proxy)
            self.assertEqual(self.receipt()["source_name"], self.old_name)
        self.assertEqual(self.agent.count("proxy.import"), 0)
        self.assert_preserved_guest()

    def test_preexisting_name_collision_is_never_adopted(self):
        self.agent.proxy["sources"].append({"name": "gateway-kit-" + REVISION,
            "id": "foreign-source", "nodes": [{"id": "c" * 16, "name": "Someone else"}]})
        with self.assertRaisesRegex(setup.CageSetupError, "proxy_revision_source_already_exists"):
            self.revise()
        self.assertEqual(self.receipt()["source_name"], self.old_name)
        self.assertEqual(self.agent.count("proxy.import"), 0)
        self.assertEqual(len(self.agent.proxy["sources"]), 2)

    def test_old_unknown_pending_blocks_source_identity_change(self):
        self.update_receipt(pending={"operation": "proxy.select", "job_id": None},
                            selected_node_id="f" * 16)
        result = self.revise()
        self.assertEqual(result["reason"], "previous_cage_operation_outcome_unknown")
        self.assertEqual(self.receipt()["source_name"], self.old_name)
        self.assertEqual(self.receipt()["pending"]["operation"], "proxy.select")
        self.assertEqual(self.agent.count("proxy.import"), 0)
        self.assert_preserved_guest()

    def test_observed_old_pending_is_reconciled_before_switching_name(self):
        self.update_receipt(pending={"operation": "proxy.import", "job_id": None})
        result = self.revise()
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertEqual(self.receipt()["source_name"], "gateway-kit-" + REVISION)
        self.assertIsNone(self.receipt()["pending"])
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assert_preserved_guest()

    def test_lost_new_import_reply_reconciles_same_revision_without_duplicate(self):
        self.agent.after["proxy.import"] = [{"status": "error", "code": "outcome_unknown"}]
        self.assertEqual(self.revise()["reason"], "cage_outcome_unknown")
        self.assertEqual(self.receipt()["pending"]["operation"], "proxy.import")
        self.assertEqual(self.receipt()["source_name"], "gateway-kit-" + REVISION)
        result = self.revise()
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertIsNone(self.receipt()["pending"])
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assertEqual(len(self.agent.proxy["sources"]), 2)
        self.assert_preserved_guest()

    def test_unobserved_new_import_blocks_even_a_different_requested_revision(self):
        self.agent.before["proxy.import"] = [{"status": "error", "code": "outcome_unknown"}]
        self.assertEqual(self.revise()["reason"], "cage_outcome_unknown")
        result = self.revise(proxy_revision=NEXT_REVISION)
        self.assertEqual(result["reason"], "previous_cage_operation_outcome_unknown")
        self.assertEqual(self.receipt()["source_name"], "gateway-kit-" + REVISION)
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assertEqual(len(self.agent.proxy["sources"]), 1)
        self.assert_preserved_guest()

    def test_accepted_import_job_resumes_original_job_and_same_revision(self):
        self.agent.async_operations.add("proxy.import")
        self.assertEqual(self.revise(wait_seconds=0)["reason"], "cage_job_still_running")
        self.assertIsNotNone(self.receipt()["pending"]["job_id"])
        result = self.revise(wait_seconds=10)
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assertEqual(len(self.agent.proxy["sources"]), 2)
        self.assert_preserved_guest()

    def test_missing_content_after_name_saved_cannot_report_old_node_as_ready(self):
        # Simulates a crash after saving the requested source name and before
        # mutate() records/sends its import. The old guest is still healthy.
        self.update_receipt(source_name="gateway-kit-" + REVISION)
        with self.assertRaisesRegex(setup.CageSetupError, "proxy_revision_requires_explicit_content"):
            self.prepare(proxy_revision=REVISION)
        self.assertEqual(self.agent.count("proxy.import"), 0)
        self.assertEqual(self.agent.proxy["selected"], NODE)
        result = self.revise()
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertEqual(self.agent.count("proxy.import"), 1)

    def test_completed_import_without_observed_source_stays_unresolved(self):
        original_apply = self.agent.apply

        def no_effect(operation, payload):
            if operation != "proxy.import":
                original_apply(operation, payload)

        with mock.patch.object(self.agent, "apply", side_effect=no_effect):
            self.assertEqual(self.revise()["reason"], "cage_proxy_import_not_observed")
        self.assertEqual(self.receipt()["pending"], {"operation": "proxy.import", "job_id": None})
        self.assertEqual(self.revise()["reason"], "previous_cage_operation_outcome_unknown")
        self.assertEqual(self.agent.count("proxy.import"), 1)
        self.assert_preserved_guest()

    def test_force_selection_returns_owned_nodes_despite_current_selection(self):
        self.agent.proxy["sources"].append({"name": "unrelated-source", "id": "other",
                                          "nodes": [{"id": "d" * 16, "name": "Other source"}]})
        result = self.prepare(force_node_selection=True)
        self.assertEqual(result["reason"], "cage_proxy_node_selection_required")
        self.assertEqual(result["nodes"], [{"id": NODE, "name": "Previous exit"}])
        self.assertEqual(self.agent.count("proxy.select"), 0)
        self.assertEqual(self.agent.count("proxy.import"), 0)
        self.assertEqual(self.prepare(force_node_selection=True, selected_node_id=NODE)["status"], "ready")

    def test_revision_does_not_turn_saved_ready_state_into_network_resume_permission(self):
        self.update_receipt(created_environment=True, ready=True)
        result = self.revise()
        self.agent.proxy["network_open"] = False
        result = self.revise(selected_node_id=result["nodes"][0]["id"])
        self.assertEqual(result["reason"], "existing_cage_network_pause_preserved")
        self.assertEqual(self.agent.count("network.check"), 0)
        self.assertTrue(self.receipt()["ready"])
        self.assertEqual(self.agent.count("environment.start"), 0)


if __name__ == "__main__":
    unittest.main()
