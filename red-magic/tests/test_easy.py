"""Simple console ownership, recovery and interaction checks; no live changes."""
import contextlib
import io
import json
import os
from pathlib import Path
import shlex
import tempfile
import types
import unittest
from unittest import mock

import easy
import oneclick
import updates
from integrations import cc_gateway
from provisioning import easy_entry, easy_state, update_schedule
from provisioning.common import ActionRequired, Journal, SetupError, read_private, write_json


class Fixture(unittest.TestCase):
    def setUp(self):
        original_umask = os.umask(0o077)
        os.umask(original_umask)
        self.addCleanup(os.umask, original_umask)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / 'alice-installer'
        self.plan = {'schema': 1, 'user': 'alice', 'url': 'https://api.example.com',
            'model': 'provider/claude', 'privacy': 'minimal', 'network': False,
            'proxy_group': 'PROXY', 'route_release_sha': None, 'claude_version': None,
            'profile_state': str(self.root / 'profiles'), 'bin_dir': str(self.root / 'bin')}
        self.journal = Journal(self.state, 'native-client', 'alice', self.plan)
        self.toolkit = self.root / 'toolkit'
        self.toolkit.mkdir(mode=0o700)
        (self.toolkit / 'updates.py').write_text('# fixture\n')
        self.journal.data['toolkit_directory'] = str(self.toolkit)
        self.journal.complete({'user': 'alice', 'client_mode': 'native',
            'endpoint': self.plan['url'], 'model': self.plan['model'], 'profile_state': self.plan['profile_state'],
            'inference_tested': False, 'private_test_field': 'SECRET_SENTINEL'})
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(easy_state, '_is_root', return_value=False).start()
        mock.patch.object(easy.platform, 'system', return_value='Linux').start()
        mock.patch.object(updates, '_role').start()
        self.stream = io.StringIO()
        self.output = contextlib.redirect_stdout(self.stream)
        self.output.__enter__()
        self.addCleanup(self.output.__exit__, None, None, None)

    def record(self):
        return easy_state.read_installation(self.state)

    def policy(self):
        record = self.record()
        with mock.patch.object(update_schedule, 'install', return_value={
                'status': 'enabled', 'scheduler_active': True}):
            updates.configure(record['updates_state_dir'], role='native-client', identity='alice',
                target=record['target'], toolkit_directory=self.toolkit, network=False)
        return updates.load_policy(record['updates_state_dir'])

    def failed_maintenance(self):
        self.journal.data.update(status='action_required', current_stage='定期仓库与组件更新任务',
            stages={'ccg 实际鉴权与模型检查': 'verified', '定期仓库与组件更新任务': 'action_required'})
        self.journal.save()
        return self.record()


class ImportTests(Fixture):
    def connection(self, name='a connection.json', **changes):
        value = {'schema': 1, 'kind': 'claude-gateway-connection', 'name': 'alice',
                 'url': self.plan['url'], 'model': self.plan['model'], 'key': 'SECRET_SENTINEL'}
        value.update(changes)
        filename = self.root / name
        filename.write_text(json.dumps(value))
        filename.chmod(0o644)
        return filename

    def test_dragged_connection_closes_permissions_without_disclosing_key(self):
        file = self.connection()
        with mock.patch('builtins.input', side_effect=['1', shlex.quote(str(file))]):
            args = easy.connection_arguments('native-client')
        self.assertEqual(args, ['--connection', str(file)])
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(file.read_text())['key'], 'SECRET_SENTINEL')
        self.assertNotIn('SECRET_SENTINEL', self.stream.getvalue())

    def test_invalid_url_key_and_model_each_allow_reselection(self):
        for field, value in [('url', 'http://untrusted.example.com'), ('key', 'invalid key'), ('model', 'bad model')]:
            file = self.connection(**{field: value})
            with self.subTest(field=field), mock.patch('builtins.input', side_effect=['1', str(file), '0']):
                self.assertIsNone(easy.connection_arguments('native-client'))
        self.assertNotIn('SECRET_SENTINEL', self.stream.getvalue())

    def test_cage_private_endpoint_can_be_reselected(self):
        file = self.connection(url='http://127.0.0.1:18080')
        with mock.patch('builtins.input', side_effect=['1', str(file), '0']):
            self.assertIsNone(easy.connection_arguments('client'))

    def test_import_rejects_links_hardlinks_and_oversized_files(self):
        file = self.connection()
        link = self.root / 'link.json'
        link.symlink_to(file)
        with self.assertRaises(SetupError): easy.protect_input_file(str(link))
        hard = self.root / 'hard.json'
        os.link(file, hard)
        with self.assertRaises(SetupError): easy.protect_input_file(str(file))
        hard.unlink()
        self.assertEqual(file.stat().st_mode & 0o777, 0o644)
        with self.assertRaises(SetupError): easy.protect_input_file(str(file), maximum=1)

    def test_file_path_is_data_and_never_shell_evaluated(self):
        file = self.connection(name='$(touch NEVER_EXECUTE).json')
        self.assertEqual(easy.protect_input_file(str(file)), file)
        self.assertFalse((self.root / 'NEVER_EXECUTE').exists())


class TargetTests(Fixture):
    def test_update_cannot_follow_other_users_policy(self):
        policy = self.policy()
        policy['identity'] = 'bob'
        policy['target'] = {**policy['target'], 'profile_name': 'bob'}
        write_json(Path(self.record()['updates_state_dir']) / 'policy.json', policy)
        with mock.patch.object(updates, 'run_updates') as apply, self.assertRaises(ActionRequired):
            easy.update_now(self.record(), check_only=True)
        apply.assert_not_called()

    def test_settings_cannot_change_other_targets_task(self):
        policy = self.policy()
        policy['target']['profile_state'] = str(self.root / 'other-profiles')
        write_json(Path(self.record()['updates_state_dir']) / 'policy.json', policy)
        with mock.patch('builtins.input', side_effect=['3']), \
             mock.patch.object(updates, 'reconfigure') as change, self.assertRaises(ActionRequired):
            easy.update_settings(self.record())
        change.assert_not_called()

    def test_settings_parse_time_and_show_real_scheduler_failure(self):
        self.policy()
        failure = {'status': 'action_required', 'schedule': {'reason': 'systemd_user_manager_unavailable'}}
        with mock.patch('builtins.input', side_effect=['1', '29:89', '04:15']), \
             mock.patch.object(updates, 'reconfigure', return_value=failure) as change:
            easy.update_settings(self.record())
        self.assertEqual(change.call_args.kwargs, {'mode': 'auto', 'hour': 4, 'minute': 15})
        self.assertIn('正常登录会话', self.stream.getvalue())
        self.assertNotIn('已保存并确认任务启用', self.stream.getvalue())

    def test_no_policy_manual_update_initializes_off_and_then_applies(self):
        with mock.patch.object(updates, 'initialize_from_installer', return_value={'status': 'disabled'}) as init, \
             mock.patch.object(updates, 'run_updates', return_value={'status': 'completed', 'components': []}) as run:
            easy.update_now(self.record())
        self.assertEqual(init.call_args.kwargs, {'mode': 'off'})
        self.assertEqual(run.call_args.kwargs, {'action': 'apply'})

    def test_server_update_default_is_only_check_until_explicit_choice(self):
        record = self.record()
        record['role'] = 'server'
        with mock.patch.object(easy, '_ensure_policy'), mock.patch('builtins.input', side_effect=['']), \
             mock.patch.object(updates, 'run_updates', return_value={'status': 'completed', 'components': []}) as run:
            easy.update_now(record)
        self.assertEqual(run.call_args.kwargs, {'action': 'check'})


class ResumeTests(Fixture):
    def test_scheduler_only_resume_never_reads_or_reinstalls_profile_credentials(self):
        record = self.failed_maintenance()
        self.assertTrue(record['runtime_prepared'])
        with mock.patch.object(easy_state, 'check_connection', return_value={'status': 'ready'}), \
             mock.patch.object(oneclick, 'persist_source', return_value=str(self.toolkit)), \
             mock.patch.object(oneclick, 'finalize_console', side_effect=lambda journal, value: value), \
             mock.patch.object(oneclick, 'finalize_updates', side_effect=lambda journal, args, value, **kw: value) as finish, \
             mock.patch.object(oneclick, 'show_simple_summary'), mock.patch.object(oneclick, 'main') as install, \
             mock.patch.object(cc_gateway, '_generation') as credentials:
            self.assertEqual(easy.continue_installation(record), 0)
        install.assert_not_called()
        credentials.assert_not_called()
        self.assertEqual(finish.call_args.kwargs['state_dir'], Path(record['updates_state_dir']))
        self.assertEqual(self.journal.plan['privacy'], 'minimal')

    def test_scheduler_resume_keeps_failed_health_and_does_not_activate_task(self):
        record = self.failed_maintenance()
        with mock.patch.object(easy_state, 'check_connection', return_value={'status': 'failed'}), \
             mock.patch.object(oneclick, 'finalize_updates') as finish, self.assertRaises(ActionRequired):
            easy.finish_maintenance(record)
        finish.assert_not_called()
        self.assertEqual(self.record()['status'], 'action_required')

    def test_scheduler_recovery_completes_journal_without_reverting_user_configuration(self):
        record = self.failed_maintenance()
        profile_file = self.root / 'profiles/current-user-settings.json'
        write_json(profile_file, {'key': 'NEW_CURRENT_KEY', 'privacy': 'strict', 'model': 'changed-model'})
        before = profile_file.read_bytes()
        result = {'status': 'enabled', 'mode': 'auto', 'state_dir': record['updates_state_dir'],
                  'schedule': {'status': 'enabled', 'scheduler_active': True}}
        with mock.patch.object(easy_state, 'check_connection', return_value={'status': 'ready'}), \
             mock.patch.object(oneclick, 'persist_source', return_value=str(self.toolkit)), \
             mock.patch.object(oneclick, 'finalize_console', side_effect=lambda journal, value: value), \
             mock.patch.object(updates, 'configure', return_value=result) as configure:
            self.assertEqual(easy.finish_maintenance(record), 0)
        self.assertEqual(self.record()['status'], 'complete')
        self.assertEqual(profile_file.read_bytes(), before)
        self.assertEqual(configure.call_args.args[0], Path(record['updates_state_dir']))
        self.assertNotIn('NEW_CURRENT_KEY', self.stream.getvalue())

    def test_early_resume_keeps_saved_nonsecret_paths_and_asks_for_secret_normally(self):
        self.journal.data['status'] = 'failed'
        self.journal.save()
        with mock.patch.object(oneclick, 'main', return_value=0) as install, \
             mock.patch.object(cc_gateway, '_generation') as credentials:
            easy.continue_installation(self.record())
        args = install.call_args.args[0]
        self.assertEqual(args[:2], ['native-client', '--simple'])
        self.assertIn(self.plan['profile_state'], args)
        self.assertIn(str(self.state), args)
        self.assertNotIn('--connection', args)
        credentials.assert_not_called()

    def test_completed_installation_is_not_reinstalled(self):
        with mock.patch.object(oneclick, 'main') as install:
            easy.continue_installation(self.record())
        install.assert_not_called()


class InteractionTests(Fixture):
    def test_old_install_gets_console_without_replaying_setup_or_changing_schedule(self):
        before = self.journal.file.read_bytes()
        ready = {'status': 'ready', 'path': str(self.root / 'cgk')}
        with mock.patch.object(oneclick, 'persist_source', return_value=str(self.toolkit)) as persist, \
             mock.patch.object(easy_entry, 'ensure_shortcut', return_value=ready) as shortcut, \
             mock.patch.object(oneclick, 'main') as install, mock.patch.object(updates, 'configure') as schedule:
            self.assertEqual(easy.prepare_menu_entry(self.record()), ready)
        persist.assert_called_once_with('client')
        shortcut.assert_called_once_with(str(self.toolkit), role='native-client')
        install.assert_not_called()
        schedule.assert_not_called()
        self.assertEqual(self.journal.file.read_bytes(), before)
        command_line = next(line for line in self.stream.getvalue().splitlines()
                            if line.startswith('下次打开此安装的管理菜单：'))
        self.assertEqual(shlex.split(command_line.split('：', 1)[1]),
                         [str(self.root / 'cgk'), '--state-dir', str(self.state)])

    def test_server_management_entry_keeps_exact_state_and_sudo(self):
        record = {**self.record(), 'role': 'server'}
        ready = {'status': 'ready', 'path': str(self.root / 'cgk')}
        with mock.patch.object(oneclick, 'persist_source', return_value=str(self.toolkit)), \
             mock.patch.object(easy_entry, 'ensure_shortcut', return_value=ready):
            easy.prepare_menu_entry(record)
        command_line = next(line for line in self.stream.getvalue().splitlines()
                            if line.startswith('下次打开此安装的管理菜单：'))
        self.assertEqual(shlex.split(command_line.split('：', 1)[1]),
                         ['sudo', '--', str(self.root / 'cgk'), '--state-dir', str(self.state)])

    def test_unavailable_shortcut_uses_shared_checked_fallback_without_reinstall(self):
        expected = shlex.join([str(self.root / 'python'), '-E', '-s', str(self.toolkit / 'easy.py'),
                               '--state-dir', str(self.state)])
        with mock.patch.object(oneclick, 'persist_source', return_value=str(self.toolkit)), \
             mock.patch.object(easy_entry, 'ensure_shortcut', return_value={'status': 'action_required'}), \
             mock.patch.object(oneclick, '_console_command', return_value=expected) as command, \
             mock.patch.object(oneclick, 'main') as reinstall:
            self.assertEqual(easy.prepare_menu_entry(self.record()), {'status': 'action_required'})
        self.assertEqual(command.call_args.kwargs,
                         {'role': 'native-client', 'state_dir': str(self.state),
                          'toolkit_directory': str(self.toolkit)})
        self.assertIn(expected, self.stream.getvalue())
        reinstall.assert_not_called()

    def test_menu_without_tty_never_discovers_or_installs(self):
        with mock.patch.object(easy.sys.stdin, 'isatty', return_value=False), \
             mock.patch.object(easy_state, 'discover') as discover, \
             mock.patch.object(oneclick, 'main') as install, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(easy.main([]), 2)
        discover.assert_not_called()
        install.assert_not_called()

    def test_existing_single_install_can_be_selected_without_reinstall(self):
        record = self.record()
        with mock.patch.object(easy.sys.stdin, 'isatty', return_value=True), \
             mock.patch.object(easy_state, 'discover', return_value={'installations': [record], 'issues': []}), \
             mock.patch.object(easy, 'prepare_menu_entry'), \
             mock.patch.object(easy, 'maintenance', return_value='0') as menu, \
             mock.patch('builtins.input', side_effect=['a', '2']), \
             mock.patch.object(oneclick, 'main') as install:
            self.assertEqual(easy.main([]), 0)
        menu.assert_called_once_with(record)
        install.assert_not_called()

    def test_web_command_routes_selected_install_and_local_port_without_reinstall(self):
        from provisioning import operator_ui
        record = self.record()
        with mock.patch.object(easy.sys.stdin, 'isatty', return_value=True), \
             mock.patch.object(easy_state, 'discover', return_value={'installations': [record], 'issues': []}), \
             mock.patch.object(easy, 'prepare_menu_entry'), \
             mock.patch.object(operator_ui, 'browser', return_value=0) as browser, \
             mock.patch.object(oneclick, 'main') as install:
            self.assertEqual(easy.main(['web', '--port', '18644']), 0)
        browser.assert_called_once_with(record, port=18644, open_browser=False)
        install.assert_not_called()

    def test_web_without_tty_never_opens_a_listener_or_reads_installations(self):
        from provisioning import operator_ui
        with mock.patch.object(easy.sys.stdin, 'isatty', return_value=False), \
             mock.patch.object(easy_state, 'discover') as discover, mock.patch.object(operator_ui, 'browser') as browser, \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(easy.main(['web']), 2)
        discover.assert_not_called()
        browser.assert_not_called()

    def test_multiple_profiles_require_explicit_selection(self):
        alice = self.record()
        bob = {**alice, 'name': 'bob', 'identity': 'bob'}
        with mock.patch.object(easy.sys.stdin, 'isatty', return_value=True), \
             mock.patch.object(easy_state, 'discover', return_value={'installations': [alice, bob], 'issues': []}), \
             mock.patch.object(easy, 'prepare_menu_entry'), \
             mock.patch('builtins.input', side_effect=['a', '2', '2']), mock.patch.object(easy, 'maintenance', return_value='0') as menu:
            easy.main([])
        menu.assert_called_once_with(bob)

    def test_invalid_menu_number_retries_and_eof_returns(self):
        with mock.patch('builtins.input', side_effect=['99', EOFError]):
            self.assertEqual(easy.choose('test', [('1', 'one'), ('0', 'back')]), '0')

    def test_safe_diagnostics_exclude_extra_journal_fields_and_raw_logs(self):
        self.journal.plan['key'] = 'SECRET_SENTINEL'
        self.journal.data['raw_logs'] = 'SECRET_SENTINEL'
        self.journal.save()
        filename = easy.export_diagnostics(self.record())
        raw = read_private(filename)
        self.assertNotIn(b'SECRET_SENTINEL', raw)
        result = json.loads(raw)
        self.assertFalse(result['credentials_included'])
        self.assertFalse(result['raw_logs_included'])
        self.assertEqual(filename.stat().st_mode & 0o777, 0o600)

    def test_status_never_claims_live_health_from_complete_journal(self):
        easy.show_summary(self.record())
        output = self.stream.getvalue()
        self.assertIn('尚未检查', output)
        self.assertNotIn('检查通过', output)
        self.assertNotIn('SECRET_SENTINEL', output)

    def test_menu_and_safe_diagnostics_preserve_historical_failure_guidance(self):
        self.journal.data.update(status='action_required', current_stage='ccg 实际鉴权与模型检查',
                                 error_type='PRIVATE_FAILURE_SENTINEL', error='PRIVATE_FAILURE_SENTINEL')
        self.journal.save()
        before = self.journal.file.read_bytes()
        record = self.record()
        easy.show_summary(record)
        filename = easy.export_diagnostics(record)
        report = json.loads(filename.read_text())
        advice = report['installation']['installation_guidance']
        self.assertEqual(advice['stage'], 'Red Magic 本机鉴权与模型检查')
        self.assertIs(advice['cause_verified'], False)
        self.assertIn('不代表已确认当前故障原因', self.stream.getvalue())
        self.assertIn('模型授权', self.stream.getvalue())
        self.assertNotIn('PRIVATE_FAILURE_SENTINEL', filename.read_text() + self.stream.getvalue())
        self.assertEqual(self.journal.file.read_bytes(), before)

    def test_details_distinguish_current_profile_from_historical_plan(self):
        result = {'installation_status': 'complete', 'updates': {},
                  'current_config': {'status': 'configured', 'endpoint': 'https://current.example.com',
                                     'model': 'provider/current-model', 'privacy': 'strict'}}
        with mock.patch.object(easy_state, 'summary', return_value=result):
            easy.show_details(self.record())
        output = self.stream.getvalue()
        self.assertIn('当前本机配置（已读取，尚未联网鉴权）', output)
        self.assertIn('模型：provider/current-model', output)
        self.assertIn('安装时模型：provider/claude', output)
        self.assertIn('历史记录，不代表当前配置', output)

    def test_check_prints_actionable_safe_guidance(self):
        result = {'status': 'failed', 'scope': 'gateway', 'checked_at': '2026-11-14T00:00:00Z',
                  'message': '入口拒绝当前 Key。', 'next_step': '请管理员核对用户是否启用。',
                  'private_extra': 'SECRET_SENTINEL', 'inference_tested': False}
        with mock.patch.object(easy_state, 'check_connection', return_value=result):
            self.assertEqual(easy.show_check(self.record()), result)
        output = self.stream.getvalue()
        self.assertIn('下一步：请管理员核对用户是否启用。', output)
        self.assertNotIn('SECRET_SENTINEL', output)

    def test_project_selection_is_passed_as_cwd_and_never_shell_command(self):
        project = self.root / 'project with spaces'
        project.mkdir()
        with mock.patch('builtins.input', side_effect=[shlex.quote(str(project))]), \
             mock.patch.object(easy.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)) as start:
            self.assertEqual(easy.start_native(self.record()), 0)
        self.assertEqual(start.call_args.kwargs['cwd'], project)
        self.assertEqual(start.call_args.args[0][-2:], ['run', 'alice'])
        self.assertNotIn('SECRET_SENTINEL', repr(start.call_args))
        self.assertNotIn('shell', start.call_args.kwargs)

    def test_declining_project_does_not_start_or_probe_claude(self):
        with mock.patch('builtins.input', side_effect=['0']), mock.patch.object(easy.subprocess, 'run') as start:
            self.assertEqual(easy.start_native(self.record()), 0)
        start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
