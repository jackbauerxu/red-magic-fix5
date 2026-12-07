"""Offline tests of Cage isolation, transport, atomic guest activation and recovery.

No real Cage process, account, model request, network change or VM is used.
The embedded Linux guest installer runs against real temporary files.
"""
from contextlib import redirect_stderr, redirect_stdout
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zlib

from integrations.cc_privacy import env_for_mode


SCRIPT = Path(__file__).resolve().parents[1] / "integrations" / "cage.py"
SPEC = importlib.util.spec_from_file_location("cage_integration", SCRIPT)
cage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cage)
KEY = "cg-private-test-key-not-for-logs"
KEY2 = "cg-rotated-private-test-key"
MODEL = "anthropic/claude-example"

# Exact shipped kit 4.0 wrapper, retained as a compressed immutable fixture.
# Tests must not depend on another installed version or an external ZIP file.
LEGACY_WRAPPER = zlib.decompress(base64.b85decode(
    b"c-oa%ZFAc;68^4Vf%0ZLWGd0Jb8T9+>Qu4i*keWVDE8g8u7(4XpoEwrSb&tH=JMaW3xE`9(W<KtHbLwz_T|BY1^@NcQK96~Jx`Ca"
    b"ZN3ue>rRKSGa+-bqH2}!`!4yYMA{`nb%|tMqE<!D6ZoIg9R6<Mb<WmV%oCU_3LbT0Db^&TIcgJY>>7rh^V$6U=!Oi56DG8XSZ_&l"
    b"_DHwAkS<wobL@2Hvl-5#w7(K-=6d9aIDRP7m@gfCZqal)lhN(;^kO`3QB6ch6Rim`wpegFFjk7ZE11g1QVQvgKZPvIxk$Z1hrlm`"
    b"`A)=Q60RsuU5w1m#6l7d(G#9RZZ=FR7P(rWOJ3nWKckYRx$>+6{&Kk;fI=+5TU7QFOr`5p0!*(@&LN{yk)MkqjkIF}0(r=JTChr#"
    b"$GQ&whv4$VWP0VISzqPBT13nn5J|aW_0XJzrw=UB)p5MK86Cz~Lp?)i8j)1wJKJZM^S`%kVg<99tB6Y$=0a|5Ix@*Okn!P-ESOD3"
    b"EuA*ckg)XwXu7z@urJ>9`=Du3s5QHg91cE+2V+R<*<5P%S}Gx^!!Z!7o_zth#ps3dmn?^Y+Zv&GOqp~l^QGzcv$OFN(_a&}FZyrZ"
    b"pqLGvumsG(+mn-4<5k88ny_h<j7BztYpxVem&0=kb}$hvEOL6EF!Sb_q$1ktb#A0&K7OY~O9&n;uVl+2p_1TE2fzL(z~86_qBtTt"
    b"fg)q6bs0vpV1726PJSi-Cy-g1=h8(cac04Ec0QX-X8(1%r0=y&Pv1^vr&oH~tn%!}s0V1%1Q9?XWlE+Z-R+nCsI0h+<B<dU!Rt8E"
    b"QN$6rBJUlKPz70oVytUx8Q7t;&Yqd~F+HhpJ?~)F{{awj_5jjA*ws4)*V%!hMB8`$evNzDb5H^lU9S~X(npBThNXdc+&}p@c}4WU"
    b"Z^&`A5g=k0q&@O8sfo0KNbx_*C2V~_Pa|F2e+2jk_uHH)cSDnkCaj!`$B-Wt>&#BW7D!bgSwL0DxupjMhfVOnwuUY|@Y4A`bv&P?"
    b"A!N%no9a;l+gXT4G^br+`Q|(18}=y!M_4pO<UF^l7#?dB_Udp4u*OzH=+vdkGZF|+;j^1b7V}R-$1jgE06I{>uy$<hO3{YP$7gVf"
    b"KNJmD5Y<yunozxluoW>`!F+f>mha-EP%9V48s*zGJc#lZvMNct;woI842MKRR-?DfcN<(F@9DC^GT?}0SwchRR_X0(?guYh%M$aH"
    b"CP|Y8cY<8$&56<jG+v~5MDA=G#E3ZNA*V?IO$5AjEiBCFA9Nj#0Sc9{xk1h7LqJL-8-}^%VO~GkV&bBAM#1MQz`Pqu!1v%U4MV1s"
    b"Yb<HT{a-M<Y8Duz(LvYIy`J{%2zs+4-FDe_2>tZ1kFjgnQ}?Nz()HoKMeHH#7Qr)MXy^xO{L^xz+RTzL;iO3EhVle~(j*BJo-PIK"
    b"eGVXHfnqr{L(3*vSgz#&KH$t0P-3|vg3KB!Wx3Tr@O^ezx^cd=QkAuDJ<&P}il!g#wBF*-nyPJ4Wmg?dZ!YGu>&w&N?dZcexSda6"
    b"``6x%Zf`Dvo7vTP+I)`(zy$m~kkQg_06t5i(tT`Iffu_~ziQm^aj0BxuScjwgCf}P%L;ee20YVr>k1jUp+|lilGi8r&W?W`lH-#%"
    b"df5<{LzULHLi^z~S~la_U0aeC*x|`sAtAcXD$g@DI688)XLt(jtJX5Pzys?0;~!2ArH`diCb;fnYc5IV$3>E?X&$az>D<xYpQGMy"
    b"{oW6Y-J>52j(+*(_uk@jzkBlSw_l)g`|g+mE?QH8+?X_hZwwd?!sZh<dW6JUJDhf{HeR2MdL+VP4I3Ens?W_t&`7zOp!FRK7)jgn"
    b"an|v6bW<u~`{6oJJ_y;-ptZL*3xWNF#F&lGuTL=UrWNaRz#{~+<L$AN6{wT3zJruz?&>BM=!_k=rqRyX4tmKTOp4dJmk~uB=ZAx|"
    b"=2|@1t!b;-ED>gZC!$^?17ovZbyb4W9uma&B^8(|Yt4!s_JN@fQ8-2S8Mb_AK+_!b<&@4f4Ra3XSPMoQ;C(SfjlHKB{X2-ZRm50w"
    b"cG>IJGf~4x(|Em*jo?eMZd)3{gwZsB1A<GDqEyNKCKoVa?hRJL4@I_h8#IlKnZQNY1(6yz7g@$6=z@f=pWR0P<?440hTIX4;mCc7"
    b")5+-eY#f{dF9o;2vQBe%+8ugWZ>CB1*%e0bK+cH2*t*fVtQ*Co)YhGzU%m_AQjeTccV={b8C;Ej4KBu$>+#;~^?df9%d_!3ct4uL"
    b"8fU><keq$EX|yS}N`59XS09=h$z}2Goa@oe1@MqABGzBA%>O9xhM)_Wp{J;?F{FicX9n2Nd(2l^!gF`0yq}b|AAU;Ew5VIJ%&YoF"
    b"js2H(cvTR9AKc?5GIz1<=XYUlfz__Gt!!gIfNHZlgFaDj5am`+<>xdha^3I~Y=nBfs?UN-RimB~g@n%5yfg=+evF})zo+3t{hj?h"
    b"*xk=!HQ57pHNvpGzUP*M4Ud?eq8aZ&x$U6HSG`<3u+)t2sbalCCeD|Vhp_w6AMi{$ogoMwdw2Z>mVXyz{UhPiT(q|!;BpGOz&b>1"
    b"n3Uk50##-{BfwsOOKx>3vIVFtcXS<~L@AtEPuDwG9xV~9Y06{prMpj)mfoK`t{S+gu10%Try2*g66JGek5NS0gxjRKE!k@i+-mO{"
    b"qjnq>sw{L3a;T>_WtY6FQnA2q3mdNkMGk_Lu2~S^mB$GnJ3I{nXHZ@E%S@{++{NT_b9X#gG`?0<Uz2wg&m{Dh?voGEgX%k>?nshE"
    b"A3OCc(T_NTcV%Qm$*dU3SFCJ@d<Y1^Jw$I*4#1W>YQcBx69Dzt>-+^07K?Z"
))


class HostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.profile = self.root / "alice"
        self.profile.mkdir(mode=0o700)
        self.config = self.profile / "config.json"
        self.config.write_text("{}")
        self.config.chmod(0o600)
        self.binary = self.root / "cage-real"
        self.binary.write_text("#!/bin/sh\nexit 0\n")
        self.binary.chmod(0o700)
        self.binding = {"config": str(self.config), "cage_bin": str(self.binary), "binding_id": "a" * 32}

    def tearDown(self):
        self.temp.cleanup()

    def bind(self, name="alice", config=None, binary=None):
        with mock.patch.object(cage, "capabilities", return_value={}):
            return cage.bind(self.state, name, str(config or self.config), str(binary or self.binary))

    def reply(self, data, **changes):
        return json.dumps({"protocol": 1, "version": "0.1.8-rc", "status": "completed",
                           "config_path": str(self.config), "data": data, **changes}).encode()

    def upstream(self, state=None, proxy=None, *, install_output=None):
        def invoke(argv, **kwargs):
            if argv[1:3] == ["agent", "capabilities"]:
                data = self.reply({"operations": [{"name": "status"}, {"name": "proxy.status"}]})
            elif argv[1:4] == ["agent", "call", "status"]:
                data = self.reply(state if state is not None else {"ready": True, "vm_running": True})
            elif argv[1:4] == ["agent", "call", "proxy.status"]:
                data = self.reply(proxy if proxy is not None else {"network_open": True})
            elif argv[1] == "run":
                data = install_output if install_output is not None else (cage.INSTALL_MARKER + "\n").encode()
            else:
                self.fail("unexpected command")
            return subprocess.CompletedProcess(argv, 0, data, b"")
        return invoke

    def test_bind_is_private_idempotent_and_contains_no_credential(self):
        first = self.bind()
        self.assertEqual(self.bind(), first)
        registry = self.state / cage.REGISTRY
        self.assertNotIn(KEY, registry.read_text())
        self.assertEqual(set(first), {"config", "cage_bin", "binding_id"})
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(registry.stat().st_mode), 0o600)

    def test_same_profile_different_filename_or_name_is_rejected(self):
        self.bind()
        alternate = self.profile / "other.json"
        alternate.write_text("{}"); alternate.chmod(0o600)
        for path in (self.config, alternate):
            with self.subTest(path=path), self.assertRaises(cage.CageError):
                self.bind("bob", path)

    def test_nested_profile_is_not_independent(self):
        self.bind()
        nested = self.profile / "nested" / "config.json"
        nested.parent.mkdir(mode=0o700)
        nested.write_text("{}"); nested.chmod(0o600)
        with self.assertRaises(cage.CageError):
            self.bind("bob", nested)

    def test_different_os_filesystem_case_alias_is_caught_by_samefile(self):
        first = Path("/profile/Alice")
        second = Path("/profile/alice")
        with mock.patch.object(os.path, "samefile", side_effect=lambda a, b: {a, b} == {first, second}):
            self.assertTrue(cage._overlap(first, second))

    def test_existing_name_is_not_rebound(self):
        self.bind()
        before = (self.state / cage.REGISTRY).read_bytes()
        other = self.root / "bob" / "config.json"
        other.parent.mkdir(mode=0o700); other.write_text("{}"); other.chmod(0o600)
        with self.assertRaises(cage.CageError):
            self.bind("alice", other)
        self.assertEqual((self.state / cage.REGISTRY).read_bytes(), before)

    @unittest.skipIf(os.name == "nt", "symlink permissions differ")
    def test_profile_symlink_is_refused_but_official_cli_symlink_resolves(self):
        link = self.root / "profile-alias"
        link.symlink_to(self.profile, target_is_directory=True)
        with self.assertRaises(cage.CageError):
            self.bind(config=link / "config.json")
        binary = self.root / "claude-cage"
        binary.symlink_to(self.binary)
        self.assertEqual(self.bind(binary=binary)["cage_bin"], str(self.binary))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO unavailable")
    def test_fifo_private_file_is_refused_without_opening(self):
        path = self.root / "key-fifo"
        os.mkfifo(path, 0o600)
        with mock.patch.object(os, "open", side_effect=AssertionError("must not open FIFO")):
            with self.assertRaises(cage.CageError):
                cage._read(path)

    def test_registry_schema_boolean_is_not_version_one(self):
        self.state.mkdir(mode=0o700)
        path = self.state / cage.REGISTRY
        path.write_text('{"schema":true,"bindings":{}}'); path.chmod(0o600)
        with self.assertRaises(cage.CageError):
            cage.get_binding(self.state, "alice")

    def test_capabilities_unknown_protocol_or_wrong_target_fail_closed(self):
        for extra in ({"protocol": 2}, {"protocol": True}, {"config_path": str(self.root / "other.json")}, {"status": "accepted"}):
            with self.subTest(extra=extra), mock.patch.object(cage, "_capture", return_value=self.reply({}, **extra)):
                with self.assertRaises(cage.CageError):
                    cage.capabilities(self.binding)

    def test_status_only_returns_whitelist_not_upstream_credentials(self):
        state = {"ready": True, "vm_running": True, "workspace": KEY, "safety": {"secret": KEY}}
        with mock.patch.object(subprocess, "run", side_effect=self.upstream(state=state, proxy={"network_open": True, "sources": [KEY]})):
            summary = cage.probe(self.binding)
        self.assertTrue(summary["usable"])
        self.assertNotIn(KEY, json.dumps(summary))

    def test_all_runtime_blockers_prevent_guest_mutation(self):
        for state in ({"ready": False, "vm_running": False},
                      {"ready": True, "vm_running": True, "guest_system": "macos"},
                      {"ready": True, "vm_running": True, "guest_system": "windows-11"},
                      {"ready": True, "vm_running": True, "guest_system_error": KEY},
                      {"ready": True, "vm_running": True, "environment_update_required": True},
                      {"ready": True, "vm_running": True, "network_error": KEY},
                      {"ready": True, "vm_running": True, "job": {"running": True}}):
            with self.subTest(state=state), mock.patch.object(subprocess, "run", side_effect=self.upstream(state=state)) as child:
                with self.assertRaises(cage.CageError) as failure:
                    cage.install(self.binding, "https://api.example.com", MODEL, KEY)
                self.assertNotIn(KEY, str(failure.exception))
                self.assertTrue(all(call.args[0][1] == "agent" for call in child.call_args_list))

    def test_network_pause_is_preserved(self):
        with mock.patch.object(subprocess, "run", side_effect=self.upstream(proxy={"network_open": False})) as child:
            with self.assertRaises(cage.CageError):
                cage.install(self.binding, "https://api.example.com", MODEL, KEY)
        self.assertFalse(any("network.check" in call.args[0] for call in child.call_args_list))
        self.assertFalse(any(call.args[0][1] == "run" for call in child.call_args_list))

    def test_key_is_only_stdin_and_run_configuration_uses_environment(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_AUTH_TOKEN": "host-secret", "CLAUDE_CONFIG_DIR": "/host/claude"}), \
             mock.patch.object(subprocess, "run", side_effect=self.upstream()) as child:
            cage.install(self.binding, "https://api.example.com/", MODEL, KEY)
        request = child.call_args_list[-1]
        self.assertEqual(request.args[0][1:5], ["run", "python3", "-I", "-c"])
        self.assertNotIn(KEY, repr(request.args))
        self.assertNotIn(KEY, repr(request.kwargs["env"]))
        self.assertEqual(json.loads(request.kwargs["input"])["key"], KEY)
        self.assertEqual(request.kwargs["env"]["CLAUDE_CAGE_CONFIG"], str(self.config))
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", request.kwargs["env"])
        self.assertNotIn("CLAUDE_CONFIG_DIR", request.kwargs["env"])

    def test_missing_or_duplicate_success_marker_never_claims_success(self):
        for output in (b"no completion\n", (cage.INSTALL_MARKER + "\n") .encode() * 2):
            with mock.patch.object(subprocess, "run", side_effect=self.upstream(install_output=output)):
                with self.assertRaises(cage.CageError):
                    cage.install(self.binding, "https://api.example.com", MODEL, KEY)

    def test_failed_child_output_is_never_forwarded(self):
        self.bind()
        raw = KEY.encode()
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, raw, raw)), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            result = cage.main(["--state-dir", str(self.state), "status", "alice"])
        self.assertEqual(result, 1)
        self.assertNotIn(KEY, out.getvalue() + err.getvalue())

    def test_run_no_arguments_or_settings_override_never_executes(self):
        for arguments in ([], ["--"], ["--settings", KEY], ["--model=other"], ["--setting-sources=project"]):
            with self.subTest(arguments=arguments), mock.patch.object(subprocess, "run") as child:
                with self.assertRaises(cage.CageError):
                    cage.run(self.binding, arguments)
                child.assert_not_called()

    def test_https_root_url_is_required(self):
        for url in ("http://example.com", "https://u:p@example.com", "https://example.com/v1", "https://example.com/?key=x"):
            with self.subTest(url=url), self.assertRaises(cage.CageError):
                cage.normalize_url(url)

    def test_privacy_none_is_omitted_but_explicit_mode_is_sent_on_private_stdin(self):
        for mode in (None, "minimal", "strict", "off"):
            with self.subTest(mode=mode), mock.patch.object(subprocess, "run", side_effect=self.upstream()) as child:
                cage.install(self.binding, "https://api.example.com", MODEL, KEY, privacy=mode)
            request = child.call_args_list[-1]
            payload = json.loads(request.kwargs["input"])
            if mode is None:
                self.assertNotIn("privacy", payload)
            else:
                self.assertEqual(payload["privacy"], mode)
            self.assertNotIn(KEY, repr(request.args))
        with mock.patch.object(cage, "probe") as probe:
            with self.assertRaises(cage.CageError) as failure:
                cage.install(self.binding, "https://api.example.com", MODEL, KEY, privacy=KEY)
            probe.assert_not_called()
        self.assertNotIn(KEY, str(failure.exception))

    def test_host_tls_environment_preserves_custom_ca_and_removes_verification_bypasses(self):
        inherited = {"NODE_TLS_REJECT_UNAUTHORIZED": "0", "PYTHONHTTPSVERIFY": "0", "GIT_SSL_NO_VERIFY": "1",
                     "NODE_EXTRA_CA_CERTS": "/org/root.pem", "SSL_CERT_FILE": "/org/tls.pem"}
        with mock.patch.dict(os.environ, inherited, clear=True):
            env = cage._env(self.binding)
        for name in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY", "GIT_SSL_NO_VERIFY"):
            self.assertNotIn(name, env)
        self.assertEqual(env["NODE_EXTRA_CA_CERTS"], inherited["NODE_EXTRA_CA_CERTS"])
        self.assertEqual(env["SSL_CERT_FILE"], inherited["SSL_CERT_FILE"])

    def test_status_reports_only_configured_profile_not_network_isolation_or_key(self):
        raw = (cage.STATUS_MARKER + json.dumps({"installed": True, "privacy_mode": "strict",
               "launcher_upgrade_required": False, "unexpected_secret": KEY}) + "\n").encode()
        with mock.patch.object(subprocess, "run", side_effect=self.upstream(install_output=raw)):
            result = cage.status(self.binding)
        self.assertTrue(result["installed"])
        self.assertEqual(result["privacy"]["mode"], "strict")
        self.assertTrue(result["privacy"]["configured_only"])
        self.assertFalse(result["privacy"]["network_isolation"])
        self.assertNotIn(KEY, json.dumps(result))

    def test_status_does_not_attempt_guest_read_when_vm_is_unavailable(self):
        with mock.patch.object(subprocess, "run", side_effect=self.upstream(state={"ready": False})) as child:
            result = cage.status(self.binding)
        self.assertFalse(result["privacy"]["configuration_read"])
        self.assertFalse(any(call.args[0][1] == "run" for call in child.call_args_list))

    def test_cli_privacy_option_is_forwarded_without_printing_key(self):
        with mock.patch.object(cage, "get_binding", return_value=self.binding), \
             mock.patch.object(cage, "probe", return_value={"usable": True}), \
             mock.patch.object(cage, "_key", return_value=KEY), mock.patch.object(cage, "install") as install, \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            result = cage.main(["install", "alice", "--url", "https://api.example.com", "--model", MODEL,
                                "--privacy", "strict", "--key-stdin"])
        self.assertEqual(result, 0)
        install.assert_called_once_with(self.binding, "https://api.example.com", MODEL, KEY, privacy="strict")
        self.assertNotIn(KEY, out.getvalue() + err.getvalue())


@unittest.skipUnless(sys.platform == "linux", "Linux guest filesystem tests")
class GuestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name)
        self.environment = mock.patch.object(Path, "home", return_value=self.home)
        self.environment.start()
        self.binary = self.home / ".local" / "bin" / "claude"
        self.binary.parent.mkdir(mode=0o700, parents=True)
        self.real_binary = self.home / ".local" / "lib" / "official-claude"
        self.real_binary.parent.mkdir(mode=0o700)
        self.real_binary.write_text("#!/bin/sh\nexit 0\n"); self.real_binary.chmod(0o700)
        self.binary.symlink_to(self.real_binary)
        self.guest = {"__name__": "guest_test"}
        exec(compile(cage.GUEST_SOURCE, "guest_installer", "exec"), self.guest)
        self.payload = {"operation": "install", "binding_id": "a" * 32, "url": "https://api.example.com", "model": MODEL, "key": KEY}

    def tearDown(self):
        self.environment.stop()
        self.temp.cleanup()

    def install(self, **changes):
        self.guest["install"]({**self.payload, **changes})

    def test_installed_files_are_private_and_launcher_has_no_key(self):
        self.install()
        manifest, settings_path, settings = self.guest["active"]("a" * 32)
        self.assertEqual(settings["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertEqual(stat.S_IMODE(settings_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.guest["ROOT"].stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.guest["LAUNCHER"].stat().st_mode), 0o700)
        self.assertNotIn(KEY, self.guest["LAUNCHER"].read_text())
        self.assertNotIn(KEY, json.dumps(manifest))
        self.assertEqual(set(settings), {"env"})

    def test_same_install_is_idempotent(self):
        self.install()
        before = (self.guest["ROOT"] / "active.json").read_bytes()
        self.install()
        self.assertEqual((self.guest["ROOT"] / "active.json").read_bytes(), before)
        self.assertEqual(len(list((self.guest["ROOT"] / "generations").iterdir())), 1)

    def test_rotation_can_atomically_restore_previous_generation(self):
        self.install()
        self.install(key=KEY2)
        self.assertEqual(self.guest["active"]()[2]["env"]["ANTHROPIC_AUTH_TOKEN"], KEY2)
        self.guest["rollback"]({"binding_id": "a" * 32})
        self.assertEqual(self.guest["active"]()[2]["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)

    def test_first_activation_failure_leaves_no_runnable_half_install(self):
        actual_write = self.guest["write"]
        def fail_activation(path, *args, **kwargs):
            if path.name == "active.json":
                raise OSError("injected disk failure")
            return actual_write(path, *args, **kwargs)
        with mock.patch.dict(self.guest, {"write": fail_activation}):
            with self.assertRaises(OSError):
                self.install()
        self.assertFalse((self.guest["ROOT"] / "active.json").exists())
        self.assertFalse(self.guest["LAUNCHER"].exists())
        self.assertEqual(list((self.guest["ROOT"] / "generations").iterdir()), [])

    def test_failed_rotation_preserves_previous_usable_generation(self):
        self.install()
        before = (self.guest["ROOT"] / "active.json").read_bytes()
        actual_write = self.guest["write"]
        def fail_activation(path, *args, **kwargs):
            if path.name == "active.json":
                raise OSError("injected disk failure")
            return actual_write(path, *args, **kwargs)
        with mock.patch.dict(self.guest, {"write": fail_activation}):
            with self.assertRaises(OSError):
                self.install(key=KEY2)
        self.assertEqual((self.guest["ROOT"] / "active.json").read_bytes(), before)
        self.assertEqual(self.guest["active"]()[2]["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertTrue(self.guest["LAUNCHER"].is_file())
        self.assertEqual(len(list((self.guest["ROOT"] / "generations").iterdir())), 1)

    def test_unrelated_launcher_is_not_overwritten(self):
        path = self.guest["LAUNCHER"]
        path.write_text("unrelated user script"); path.chmod(0o700)
        with self.assertRaises(self.guest["GuestError"]):
            self.install()
        self.assertEqual(path.read_text(), "unrelated user script")
        self.assertFalse((self.guest["ROOT"] / "active.json").exists())

    def test_missing_official_cli_is_not_replaced_with_path_shim(self):
        self.binary.unlink()
        with self.assertRaises((self.guest["GuestError"], OSError)):
            self.install()
        self.assertFalse(self.guest["LAUNCHER"].exists())

    def test_other_binding_cannot_overwrite_guest_owner(self):
        self.install()
        before = (self.guest["ROOT"] / "active.json").read_bytes()
        with self.assertRaises(self.guest["GuestError"]):
            self.install(binding_id="b" * 32, key=KEY2)
        self.assertEqual((self.guest["ROOT"] / "active.json").read_bytes(), before)

    def test_real_launcher_uses_direct_official_cli_and_cleans_conflicts(self):
        self.install()
        wrapper = {"__name__": "wrapper_test"}
        exec(compile(cage.WRAPPER_SOURCE, "launcher", "exec"), wrapper)
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "other-key", "CLAUDE_CODE_USE_BEDROCK": "1",
             "CLAUDE_CODE_OAUTH_TOKEN": "other-token", "CAGE_CLAUDE_ACCOUNT_ID": "subscription",
             "CLAUDE_CONFIG_DIR": "/other/profile", "PATH": "/usr/local/lib/cage-claude-bin:/usr/bin", "EDITOR": "vim"}), \
             mock.patch.object(os, "execve") as execute:
            wrapper["launch"](["--version"])
        binary, arguments, env = execute.call_args.args
        self.assertEqual(binary, str(self.binary))
        self.assertNotIn("cage-claude-account", repr(arguments))
        self.assertNotIn(KEY, repr(arguments))
        self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertEqual(env["CLAUDE_CONFIG_DIR"], str(self.guest["ROOT"] / "claude"))
        for name in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_OAUTH_TOKEN", "CAGE_CLAUDE_ACCOUNT_ID"):
            self.assertNotIn(name, env)
        self.assertEqual(env["EDITOR"], "vim")
        self.assertNotIn("cage-claude-bin", env["PATH"])
        self.assertEqual(arguments[1:3], ["--setting-sources", "user"])

    def test_launcher_rejects_direct_user_settings_override(self):
        self.install()
        wrapper = {"__name__": "wrapper_test"}
        exec(compile(cage.WRAPPER_SOURCE, "launcher", "exec"), wrapper)
        with mock.patch.object(os, "execve") as execute:
            with self.assertRaises(wrapper["GuestError"]):
                wrapper["launch"](["--settings={\"env\":{}}"])
            execute.assert_not_called()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO unavailable")
    def test_guest_fifo_never_blocks_configuration_reader(self):
        path = self.home / "fifo"
        os.mkfifo(path, 0o600)
        with mock.patch.object(os, "open", side_effect=AssertionError("FIFO must not be opened")):
            with self.assertRaises(self.guest["GuestError"]):
                self.guest["read"](path)

    def test_guest_profiles_match_shared_helper_and_legacy_three_key_schema(self):
        for mode in ("off", "minimal", "strict"):
            with self.subTest(mode=mode):
                self.assertEqual(self.guest["privacy_environment"](mode), env_for_mode(mode))
                self.install(privacy=mode)
                settings = self.guest["active"]()[2]
                self.assertEqual(set(settings), {"env"})
                self.assertEqual({key: value for key, value in settings["env"].items()
                                  if key not in self.guest["AUTH_FIELDS"]}, env_for_mode(mode))

    def test_none_preserves_existing_privacy_during_key_rotation_and_legacy_defaults(self):
        self.install()
        self.assertEqual(self.guest["privacy_mode"](self.guest["active"]()[2]), "off")
        self.install(key=KEY2)
        self.assertEqual(set(self.guest["active"]()[2]["env"]), self.guest["AUTH_FIELDS"])
        self.install(privacy="strict")
        self.install(key=KEY)
        current = self.guest["active"]()[2]
        self.assertEqual(current["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertEqual(self.guest["privacy_mode"](current), "strict")

    def test_privacy_changes_are_generations_and_rollback_restores_exact_settings(self):
        self.install(privacy="strict")
        strict = self.guest["active"]()[2]
        self.install(privacy="minimal")
        minimal = self.guest["active"]()[2]
        self.assertNotIn("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", minimal["env"])
        self.guest["rollback"]({"binding_id": self.payload["binding_id"]})
        self.assertEqual(self.guest["active"]()[2], strict)
        self.install(privacy="off")
        self.assertEqual(set(self.guest["active"]()[2]["env"]), self.guest["AUTH_FIELDS"])
        self.guest["rollback"]({"binding_id": self.payload["binding_id"]})
        self.assertEqual(self.guest["active"]()[2], strict)

    def test_privacy_configuration_does_not_rewrite_existing_user_project_or_managed_settings(self):
        files = [self.home / ".claude" / "settings.json", self.home / "project" / ".claude" / "settings.json",
                 self.home / "managed" / "managed-settings.json"]
        for path in files:
            path.parent.mkdir(parents=True, mode=0o700)
            path.write_text('{"env":{"DISABLE_TELEMETRY":"user-value"},"custom":"preserve"}')
        originals = {path: path.read_bytes() for path in files}
        for mode in ("minimal", "strict", "off"):
            self.install(privacy=mode)
        self.guest["rollback"]({"binding_id": self.payload["binding_id"]})
        self.assertEqual({path: path.read_bytes() for path in files}, originals)

    def test_off_preserves_user_privacy_flags_while_tls_bypasses_are_removed(self):
        self.install(privacy="off")
        settings = self.guest["active"]()[2]
        inherited = {"DISABLE_TELEMETRY": "user-choice", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                     "NODE_TLS_REJECT_UNAUTHORIZED": "0", "PYTHONHTTPSVERIFY": "0", "GIT_SSL_NO_VERIFY": "true",
                     "NODE_EXTRA_CA_CERTS": "/org/root.pem", "SSL_CERT_FILE": "/org/ca.pem"}
        with mock.patch.dict(os.environ, inherited, clear=True):
            env = self.guest["clean_environment"](settings["env"])
        for key in ("DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"):
            self.assertEqual(env[key], inherited[key])
        for key in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY", "GIT_SSL_NO_VERIFY"):
            self.assertNotIn(key, env)

    def test_real_exported_launcher_is_self_contained_and_preserves_cwd_and_prompts(self):
        self.install(privacy="strict")
        # Execute the bytes actually written to disk from an unrelated cwd,
        # with Python isolated mode and no package import path available.
        self.real_binary.write_text("#!" + sys.executable + "\n" +
            "import json, os, sys\n" +
            "print(json.dumps({'argv':sys.argv[1:],'cwd':os.getcwd()," +
            "'telemetry':os.getenv('DISABLE_TELEMETRY'),'strict':os.getenv('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC')," +
            "'token_present':bool(os.getenv('ANTHROPIC_AUTH_TOKEN')),'tls':os.getenv('NODE_TLS_REJECT_UNAUTHORIZED')," +
            "'ca':os.getenv('NODE_EXTRA_CA_CERTS')}))\n")
        project = self.home / "workspace"
        project.mkdir(mode=0o700)
        arguments = ["-p", "Keep literal $HOME and user text", "--system-prompt", "Use this exact project context"]
        env = {"HOME": str(self.home), "PATH": os.defpath, "NODE_TLS_REJECT_UNAUTHORIZED": "0",
               "NODE_EXTRA_CA_CERTS": "/org/custom-root.pem"}
        result = subprocess.run([sys.executable, "-I", str(self.guest["LAUNCHER"]), *arguments],
                                cwd=project, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        observed = json.loads(result.stdout)
        self.assertEqual(observed["argv"][-len(arguments):], arguments)
        self.assertEqual(observed["cwd"], str(project))
        self.assertEqual(observed["telemetry"], "1")
        self.assertEqual(observed["strict"], "1")
        self.assertTrue(observed["token_present"])
        self.assertIsNone(observed["tls"])
        self.assertEqual(observed["ca"], "/org/custom-root.pem")
        self.assertNotIn(KEY, result.stdout + result.stderr)

    def test_guest_settings_reject_unknown_keys_and_false_disable_values(self):
        self.install()
        legacy = self.guest["active"]()[2]
        for extra in ({"NODE_TLS_REJECT_UNAUTHORIZED": "0"}, {"DISABLE_TELEMETRY": "1"},
                      {**env_for_mode("minimal"), "DISABLE_TELEMETRY": "0"},
                      {**env_for_mode("strict"), "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "false"}):
            with self.subTest(extra=extra), self.assertRaises(self.guest["GuestError"]):
                self.guest["validate_settings"]({"env": {**legacy["env"], **extra}})

    def test_read_only_guest_status_never_emits_key_or_creates_missing_installation(self):
        self.assertEqual(self.guest["configuration_status"](self.payload), {"installed": False})
        self.assertFalse(self.guest["ROOT"].exists())
        self.install(privacy="minimal")
        before = {path: path.read_bytes() for path in self.guest["ROOT"].rglob("*") if path.is_file()}
        status = self.guest["configuration_status"](self.payload)
        self.assertEqual(status, {"installed": True, "privacy_mode": "minimal", "launcher_upgrade_required": False})
        self.assertNotIn(KEY, json.dumps(status))
        self.assertEqual(before, {path: path.read_bytes() for path in self.guest["ROOT"].rglob("*") if path.is_file()})

    def legacy_launcher(self):
        self.assertEqual(hashlib.sha256(LEGACY_WRAPPER).hexdigest(), cage.LEGACY_WRAPPER_SHA256)
        self.guest["LAUNCHER"].write_bytes(LEGACY_WRAPPER)
        self.guest["LAUNCHER"].chmod(0o700)

    def test_exact_legacy_launcher_upgrades_even_when_settings_are_unchanged(self):
        self.install()
        self.legacy_launcher()
        before = (self.guest["ROOT"] / "active.json").read_bytes()
        self.assertTrue(self.guest["configuration_status"](self.payload)["launcher_upgrade_required"])
        self.install()
        self.assertEqual(self.guest["LAUNCHER"].read_bytes(), cage.WRAPPER_SOURCE.encode())
        self.assertEqual((self.guest["ROOT"] / "active.json").read_bytes(), before)
        self.assertEqual(len(list((self.guest["ROOT"] / "generations").iterdir())), 1)
        self.assertEqual(set(self.guest["active"]()[2]["env"]), self.guest["AUTH_FIELDS"])

    def test_legacy_migration_activation_failure_restores_wrapper_and_previous_generation(self):
        self.install()
        self.legacy_launcher()
        before = (self.guest["ROOT"] / "active.json").read_bytes()
        actual_write = self.guest["write"]
        def fail_activation(path, *args, **kwargs):
            if path.name == "active.json":
                raise OSError("injected activation failure")
            return actual_write(path, *args, **kwargs)
        with mock.patch.dict(self.guest, {"write": fail_activation}):
            with self.assertRaises(OSError):
                self.install(privacy="minimal")
        self.assertEqual(self.guest["LAUNCHER"].read_bytes(), LEGACY_WRAPPER)
        self.assertEqual((self.guest["ROOT"] / "active.json").read_bytes(), before)
        self.assertEqual(len(list((self.guest["ROOT"] / "generations").iterdir())), 1)
        legacy = {"__name__": "legacy_wrapper_test"}
        exec(compile(LEGACY_WRAPPER, "legacy_launcher", "exec"), legacy)
        with mock.patch.object(os, "execve") as execute:
            legacy["launch"](["--version"])
        self.assertEqual(execute.call_args.args[2]["ANTHROPIC_AUTH_TOKEN"], KEY)

    def test_legacy_wrapper_requires_matching_existing_owner_and_active_generation(self):
        self.legacy_launcher()
        with self.assertRaises(self.guest["GuestError"]):
            self.install(privacy="minimal")
        self.assertEqual(self.guest["LAUNCHER"].read_bytes(), LEGACY_WRAPPER)
        self.assertFalse((self.guest["ROOT"] / "active.json").exists())

    def test_known_legacy_wrapper_does_not_allow_cross_binding_adoption(self):
        self.install()
        self.legacy_launcher()
        before = (self.guest["ROOT"] / "active.json").read_bytes()
        with self.assertRaises(self.guest["GuestError"]):
            self.install(binding_id="b" * 32, privacy="minimal")
        self.assertEqual(self.guest["LAUNCHER"].read_bytes(), LEGACY_WRAPPER)
        self.assertEqual((self.guest["ROOT"] / "active.json").read_bytes(), before)

    def test_unknown_wrapper_cannot_use_existing_owner_as_upgrade_authorization(self):
        self.install()
        self.guest["LAUNCHER"].write_bytes(LEGACY_WRAPPER + b"\n# altered\n")
        before = (self.guest["ROOT"] / "active.json").read_bytes()
        with self.assertRaises(self.guest["GuestError"]):
            self.install(privacy="minimal")
        self.assertEqual((self.guest["ROOT"] / "active.json").read_bytes(), before)
        self.assertEqual(self.guest["LAUNCHER"].read_bytes(), LEGACY_WRAPPER + b"\n# altered\n")

    def test_rollback_from_legacy_install_upgrades_wrapper_and_restores_old_settings(self):
        self.install()
        self.install(key=KEY2)
        self.legacy_launcher()
        self.guest["rollback"]({"binding_id": self.payload["binding_id"]})
        self.assertEqual(self.guest["active"]()[2]["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertEqual(self.guest["LAUNCHER"].read_bytes(), cage.WRAPPER_SOURCE.encode())

    def test_guest_errors_do_not_print_key_even_when_invalid_privacy_contains_it(self):
        payload = json.dumps({**self.payload, "privacy": KEY}).encode()
        with mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload))), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.guest["main"](), 1)
        self.assertNotIn(KEY, out.getvalue() + err.getvalue())


if __name__ == "__main__":
    unittest.main()
