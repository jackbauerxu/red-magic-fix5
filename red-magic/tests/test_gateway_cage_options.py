"""Cage gateway transport and port contracts; no VM or host services are used."""
import contextlib
import copy
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import gateway
import oneclick
from provisioning import common


def configuration(mode="tunnel", **changes):
    value = {"schema": 1, "mode": mode,
             "domain": "api.example.com" if mode != "private" else "",
             "email": "", "admin_port": 3430, "local_port": 18080,
             "metrics_port": 12000, "images": gateway.DEFAULT_IMAGES.copy()}
    value.update(changes)
    return value


def image_locks(config):
    return {name: config["images"][name].rsplit(":", 1)[0] + "@sha256:" + "1" * 64
            for name in gateway.service_set(config)}


def installation_plan(root, **changes):
    # Deliberately the pre-Cage journal schema: new options are absent.
    value = {"schema": 1, "root": str(root), "mode": "tunnel",
             "domain": "api.example.com", "origin": "new", "user_kind": "new",
             "existing_account": None, "existing_models": None,
             "cloudflare": "token", "zone_id": None, "user": "alice",
             "daily_tokens": 200000, "monthly_cost": "20.00",
             "max_concurrency": 2, "rpm": 30, "network": False,
             "proxy_group": "PROXY", "route_release_sha": None, "model": None,
             "installation_id": "a" * 32}
    value.update(changes)
    return value


class TransportConfigurationTests(unittest.TestCase):
    def test_legacy_schema_and_explicit_auto_keep_identical_compose(self):
        legacy = configuration()
        original = copy.deepcopy(legacy)
        automatic = {**legacy, "tunnel_protocol": "auto"}
        actual = gateway.make_compose("/opt/test-gateway", legacy, image_locks(legacy))
        explicit = gateway.make_compose("/opt/test-gateway", automatic, image_locks(automatic))
        self.assertEqual(actual, explicit)
        self.assertEqual(legacy, original)
        self.assertEqual(actual["services"]["cloudflared"]["command"], [
            "tunnel", "--no-autoupdate", "--metrics", "0.0.0.0:2000",
            "run", "--token-file", "/run/secrets/cloudflare_token"])
        self.assertEqual(actual["services"]["edge"]["ports"], ["127.0.0.1:18080:8080"])

    def test_http2_precedes_run_and_all_ports_remain_on_loopback(self):
        config = configuration(tunnel_protocol="http2", local_port=18443)
        rendered = gateway.make_compose("/opt/test-gateway", config, image_locks(config))
        services = rendered["services"]
        command = services["cloudflared"]["command"]
        self.assertEqual(command[command.index("--protocol") + 1], "http2")
        self.assertLess(command.index("--protocol"), command.index("run"))
        self.assertEqual(command.count("--protocol"), 1)
        self.assertEqual(services["edge"]["ports"], ["127.0.0.1:18443:8080"])
        for name, service in services.items():
            with self.subTest(service=name):
                self.assertTrue(all(port.startswith("127.0.0.1:")
                                    for port in service.get("ports", [])))
                self.assertNotEqual(service.get("network_mode"), "host")
                self.assertFalse(service.get("privileged", False))
                self.assertFalse(any("docker.sock" in mount for mount in service.get("volumes", [])))
        self.assertEqual(services["cloudflared"]["networks"], ["frontend"])
        self.assertEqual(services["magpie"]["networks"], ["backend"])

    def test_unknown_protocols_and_non_string_json_values_are_rejected(self):
        for protocol in ("h2", "HTTP2", "", "http2 --privileged", None, True, 1, [], {}):
            with self.subTest(protocol=protocol), self.assertRaises(gateway.DeployError):
                gateway.validate_config(configuration(tunnel_protocol=protocol))

    def test_transport_option_does_not_make_arbitrary_config_fields_valid(self):
        config = configuration(tunnel_protocol="http2", privileged=True)
        with self.assertRaises(gateway.DeployError):
            gateway.validate_config(config)

    def test_non_tunnel_modes_reject_explicit_network_transport(self):
        for mode in ("private", "direct"):
            for protocol in ("http2", "quic"):
                with self.subTest(mode=mode, protocol=protocol), self.assertRaises(gateway.DeployError):
                    gateway.validate_config(configuration(mode, tunnel_protocol=protocol))
            gateway.validate_config(configuration(mode, tunnel_protocol="auto"))

    def test_gateway_rejects_conflicting_and_invalid_local_ports(self):
        for port in (3430, 12000, True, "18443", 0, 1023, 65536):
            with self.subTest(port=port), self.assertRaises(gateway.DeployError):
                gateway.validate_config(configuration(local_port=port, tunnel_protocol="http2"))


class InstallationOptionsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.output = io.StringIO()
        self.addCleanup(self.output.close)
        resources = contextlib.ExitStack()
        self.addCleanup(resources.close)
        resources.enter_context(contextlib.redirect_stdout(self.output))
        resources.enter_context(contextlib.redirect_stderr(self.output))
        # Only ownership changes are replaced. Config, journals, private files,
        # staged publish, and resumed reads exercise the real implementation.
        resources.enter_context(mock.patch.object(gateway.os, "chown"))
        resources.enter_context(mock.patch.object(gateway, "run",
                                                  side_effect=AssertionError("host commands forbidden")))

    def arguments(self, *extra):
        return oneclick.parser().parse_args(["server", "--user", "alice", "--no-prompt",
                                              "--skip-network", *extra])

    def deploy(self, **changes):
        controller = gateway.Gateway(self.base / "deployment")
        plan = installation_plan(controller.root, **changes)
        journal = common.Journal(self.base / "installer", "server", str(controller.root), plan)
        oneclick.bootstrap_gateway(controller, journal.plan, journal,
                                   connector_token="test-cage-connector-token")
        return controller, journal

    def test_initialize_preserves_legacy_default_and_persists_selected_transport(self):
        token = self.base / "connector.token"
        common.write_private(token, "test-cage-connector-token")
        for protocol in ("auto", "http2", "quic"):
            with self.subTest(protocol=protocol):
                controller = gateway.Gateway(self.base / protocol)
                controller.initialize("tunnel", "api.example.com", token_file=token,
                                      local_port=18443, tunnel_protocol=protocol)
                self.assertEqual(controller.c["local_port"], 18443)
                if protocol == "auto":
                    self.assertNotIn("tunnel_protocol", controller.c)
                else:
                    self.assertEqual(controller.c["tunnel_protocol"], protocol)

    def test_invalid_initialize_options_do_not_create_partial_deployment(self):
        for changes in ({"tunnel_protocol": "unknown"}, {"local_port": 3430},
                        {"local_port": 12000}, {"tunnel_protocol": "http2"}):
            root = self.base / "invalid"
            with self.subTest(changes=changes), self.assertRaises(gateway.DeployError):
                gateway.Gateway(root).initialize("private", **changes)
            self.assertFalse(root.exists())

    def test_parser_and_new_plan_retain_cage_options(self):
        args = self.arguments("--mode", "tunnel", "--domain", "api.example.com",
                              "--local-port", "18443", "--tunnel-protocol", "http2")
        controller = gateway.Gateway(self.base / "new-deployment")
        plan = oneclick.initial_plan(args, controller)
        self.assertEqual(plan["local_port"], 18443)
        self.assertEqual(plan["tunnel_protocol"], "http2")
        self.assertFalse(controller.root.exists())

    def test_parser_rejects_unknown_protocol(self):
        with self.assertRaises(SystemExit) as failure:
            self.arguments("--tunnel-protocol", "h2")
        self.assertEqual(failure.exception.code, 2)

    def test_new_plan_defaults_match_existing_installs(self):
        controller = gateway.Gateway(self.base / "default-deployment")
        plan = oneclick.initial_plan(self.arguments("--mode", "private"), controller)
        self.assertEqual(plan["local_port"], 18080)
        self.assertEqual(plan["tunnel_protocol"], "auto")

    def test_new_plan_rejects_transport_in_private_mode(self):
        for protocol in ("http2", "quic"):
            with self.subTest(protocol=protocol), self.assertRaises(common.SetupError):
                oneclick.initial_plan(self.arguments("--mode", "private", "--tunnel-protocol", protocol),
                                      gateway.Gateway(self.base / "private-deployment"))

    def test_new_plan_rejects_conflicting_ports_before_cloud_resources(self):
        for port in (3430, 12000):
            with self.subTest(port=port), self.assertRaises(common.SetupError):
                oneclick.initial_plan(self.arguments("--mode", "tunnel", "--domain", "api.example.com",
                                                     "--local-port", str(port)),
                                      gateway.Gateway(self.base / "conflicting-deployment"))

    def test_plan_validator_rejects_non_string_protocol_without_type_error(self):
        for protocol in (None, [], {}, 1, False):
            with self.subTest(protocol=protocol), self.assertRaises(common.SetupError):
                oneclick.validate_plan(installation_plan(self.base / "invalid-plan",
                                                        tunnel_protocol=protocol))

    def test_bootstrap_publishes_configured_cage_port_and_transport(self):
        controller, journal = self.deploy(local_port=18443, tunnel_protocol="http2")
        self.assertEqual(controller.c["local_port"], 18443)
        self.assertEqual(controller.c["tunnel_protocol"], "http2")
        resumed = common.Journal(journal.directory, "server", str(controller.root))
        oneclick.validate_plan(resumed.plan)
        oneclick.bootstrap_gateway(controller, resumed.plan, resumed)
        self.assertEqual(controller.c["local_port"], 18443)

    def test_existing_deployment_preserves_port_and_protocol_when_options_absent(self):
        controller, _ = self.deploy(local_port=18443, tunnel_protocol="http2")
        plan = oneclick.initial_plan(self.arguments(), controller)
        self.assertEqual(plan["origin"], "existing")
        self.assertEqual(plan["local_port"], 18443)
        self.assertEqual(plan["tunnel_protocol"], "http2")

    def test_existing_deployment_rejects_different_options_without_modifying_files(self):
        controller, _ = self.deploy(local_port=18443, tunnel_protocol="http2")
        before = (controller.root / "config.json").read_bytes()
        for extra in (("--local-port", "18444"), ("--tunnel-protocol", "auto"),
                      ("--tunnel-protocol", "quic")):
            with self.subTest(extra=extra), self.assertRaises(common.SetupError):
                oneclick.initial_plan(self.arguments(*extra), controller)
            self.assertEqual((controller.root / "config.json").read_bytes(), before)

    def test_resumed_arguments_reject_different_port_and_protocol(self):
        plan = installation_plan(self.base / "resume", local_port=18443, tunnel_protocol="http2")
        oneclick.check_repeated_arguments(plan, self.arguments("--local-port", "18443",
                                                              "--tunnel-protocol", "http2"))
        for extra in (("--local-port", "18080"), ("--tunnel-protocol", "auto"),
                      ("--tunnel-protocol", "quic")):
            with self.subTest(extra=extra), self.assertRaises(common.SetupError):
                oneclick.check_repeated_arguments(plan, self.arguments(*extra))

    def test_bootstrap_resume_refuses_changed_live_configuration(self):
        controller, journal = self.deploy(local_port=18443, tunnel_protocol="http2")
        original = controller.c
        for changes in ({"local_port": 18444}, {"tunnel_protocol": "quic"}):
            changed = {**original, **changes}
            common.write_json(controller.root / "config.json", changed)
            before = (controller.root / "secrets/magpie_web_key").read_bytes()
            with self.subTest(changes=changes), self.assertRaises(common.SetupError), \
                    mock.patch.object(gateway.Gateway, "initialize") as initialize:
                oneclick.bootstrap_gateway(controller, journal.plan, journal)
            initialize.assert_not_called()
            self.assertEqual((controller.root / "secrets/magpie_web_key").read_bytes(), before)
        common.write_json(controller.root / "config.json", original)

    def test_legacy_journal_installs_and_resumes_with_original_defaults(self):
        controller, journal = self.deploy()
        before = journal.file.read_bytes()
        self.assertNotIn("local_port", journal.plan)
        self.assertNotIn("tunnel_protocol", journal.plan)
        self.assertEqual(controller.c["local_port"], 18080)
        self.assertNotIn("tunnel_protocol", controller.c)
        resumed = common.Journal(journal.directory, "server", str(controller.root))
        oneclick.validate_plan(resumed.plan)
        oneclick.check_repeated_arguments(resumed.plan, self.arguments())
        oneclick.check_repeated_arguments(resumed.plan, self.arguments("--local-port", "18080",
                                                                      "--tunnel-protocol", "auto"))
        oneclick.bootstrap_gateway(controller, resumed.plan, resumed)
        self.assertEqual(resumed.file.read_bytes(), before)
        for extra in (("--local-port", "18443"), ("--tunnel-protocol", "http2")):
            with self.subTest(extra=extra), self.assertRaises(common.SetupError):
                oneclick.check_repeated_arguments(resumed.plan, self.arguments(*extra))


if __name__ == "__main__":
    unittest.main()
