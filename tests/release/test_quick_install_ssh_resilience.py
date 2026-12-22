"""SSH disconnect resilience, detached worker, flock, and real-time logging tests for quick-install.sh."""
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / 'quick-install.sh'


def _wait_until(predicate, timeout: float = 10.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


@unittest.skipIf(sys.platform == 'win32' or not shutil.which('bash'), 'POSIX bash tests run on Linux/macOS')
class QuickInstallSSHResilienceTests(unittest.TestCase):
    def _base_env(self, runtime_dir: Path, log_dir: Path, hook_path: Path, **extra: str) -> dict[str, str]:
        env = dict(os.environ)
        env.pop('GH_TOKEN', None)
        env.pop('GITHUB_TOKEN', None)
        env['XUI_INSTALL_RUNTIME_DIR'] = str(runtime_dir)
        env['XUI_LOG_DIR'] = str(log_dir)
        env['XUI_TEST_WORKFLOW_CMD'] = str(hook_path)
        env['XUI_TEST_SKIP_PREREQS'] = '1'
        env['NO_COLOR'] = '1'
        env.update(extra)
        return env

    def test_piped_stdin_survives_sighup_and_completes(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            runtime_dir = base / 'run'
            log_dir = base / 'log'
            marker_started = base / 'step1.started'
            marker_done = base / 'step2.done'
            hook = base / 'hook.sh'
            hook.write_text(
                f"""#!/usr/bin/env bash
step_one() {{
  printf 'started\\n' > {marker_started!s}
  sleep 1.2
}}
step_two() {{
  printf 'finished\\n' > {marker_done!s}
}}
ui_run_step 1 2 "Simulated migration stop" step_one
ui_run_step 2 2 "Simulated migration complete" step_two
""",
                encoding='utf-8',
                newline='\n',
            )

            env = self._base_env(runtime_dir, log_dir, hook, XUI_DETACH_BACKEND='setsid')
            script_bytes = SCRIPT_PATH.read_bytes()
            proc = subprocess.Popen(
                ['bash', '-s', '--', '--upgrade', '--version', 'v1.12.1'],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            assert proc.stdin is not None
            proc.stdin.write(script_bytes)
            proc.stdin.close()

            self.assertTrue(
                _wait_until(lambda: marker_started.is_file(), timeout=8.0),
                'Detached worker did not reach step 1',
            )

            # Simulate SSH disconnect killing the foreground launcher
            proc.send_signal(signal.SIGHUP)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=3.0)

            # Worker MUST survive launcher death and finish step 2
            self.assertTrue(
                _wait_until(lambda: marker_done.is_file(), timeout=8.0),
                'Detached worker did not survive foreground SIGHUP',
            )

            status_file = runtime_dir / 'status.json'
            self.assertTrue(
                _wait_until(
                    lambda: status_file.is_file()
                    and json.loads(status_file.read_text(encoding='utf-8')).get('state') == 'succeeded',
                    timeout=5.0,
                ),
                'Worker status.json did not reach succeeded state',
            )
            status_data = json.loads(status_file.read_text(encoding='utf-8'))
            self.assertEqual(status_data['exit_code'], 0)
            self.assertEqual(status_data['mode'], 'upgrade')
            self.assertEqual(status_data['target_version'], 'v1.12.1')

    def test_systemd_run_backend_and_setsid_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            runtime_dir = base / 'run'
            log_dir = base / 'log'
            fake_bin = base / 'bin'
            fake_bin.mkdir()
            captured_argv = base / 'systemd-run-argv.txt'
            dummy_token = 'test_dummy_token_value_987654321'

            # Mock systemd-run that records its argv and launches the target command detached
            fake_sr = fake_bin / 'systemd-run'
            fake_sr.write_text(
                f"""#!/usr/bin/env bash
printf '%s\\n' "$@" > {captured_argv!s}
while (( $# > 0 )); do
  case "$1" in
    -p) shift 2 ;;
    --*) shift ;;
    *) break ;;
  esac
done
setsid "$@" </dev/null >/dev/null 2>&1 &
""",
                encoding='utf-8',
                newline='\n',
            )
            fake_sr.chmod(0o755)

            hook = base / 'hook.sh'
            hook.write_text(
                """#!/usr/bin/env bash
ui_run_step 1 1 "Mock systemd step" true
""",
                encoding='utf-8',
                newline='\n',
            )

            env = self._base_env(
                runtime_dir,
                log_dir,
                hook,
                XUI_DETACH_BACKEND='systemd',
                GH_TOKEN=dummy_token,
                PATH=f'{fake_bin}:{os.environ.get("PATH", "")}',
            )
            res = subprocess.run(
                ['bash', str(SCRIPT_PATH), '--upgrade', '--version', 'v1.12.1'],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            argv_text = captured_argv.read_text(encoding='utf-8')
            self.assertIn('--unit=3xui-work-sun-installer', argv_text)
            self.assertIn('StandardOutput=null', argv_text)
            self.assertIn('StandardError=null', argv_text)
            self.assertIn('KillMode=process', argv_text)
            self.assertIn('--collect', argv_text)
            self.assertIn('/bash', argv_text)
            self.assertNotIn(dummy_token, argv_text)

    def test_secret_env_and_runner_files_cleaned_on_success_and_failure(self):
        for expected_rc in (0, 42):
            with self.subTest(expected_rc=expected_rc):
                with tempfile.TemporaryDirectory() as td:
                    base = Path(td)
                    runtime_dir = base / 'run'
                    log_dir = base / 'log'
                    seen_token_file = base / 'seen_token.txt'
                    dummy_token = f'test_dummy_token_rc_{expected_rc}_abcdef'
                    hook = base / 'hook.sh'
                    hook.write_text(
                        f"""#!/usr/bin/env bash
printf '%s' "${{GH_TOKEN:-}}" > {seen_token_file!s}
step_check() {{
  exit {expected_rc}
}}
ui_run_step 1 1 "Check token and exit {expected_rc}" step_check
""",
                        encoding='utf-8',
                        newline='\n',
                    )

                    env = self._base_env(
                        runtime_dir,
                        log_dir,
                        hook,
                        XUI_DETACH_BACKEND='setsid',
                        GH_TOKEN=dummy_token,
                    )
                    res = subprocess.run(
                        ['bash', str(SCRIPT_PATH), '--upgrade'],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=15,
                    )
                    self.assertEqual(res.returncode, expected_rc, res.stderr)
                    self.assertEqual(seen_token_file.read_text(encoding='utf-8'), dummy_token)

                    # Verify trap EXIT removed all ephemeral staging & stream files
                    remaining = sorted(p.name for p in runtime_dir.iterdir())
                    for p in remaining:
                        self.assertFalse(p.startswith('worker-'), f'Leaked worker file in runtime_dir: {p}')
                        self.assertNotEqual(p, 'live.stream', 'Leaked live.stream after worker exit')

                    # Token string must not exist in any remaining runtime or log file
                    for folder in (runtime_dir, log_dir):
                        if folder.is_dir():
                            for fp in folder.iterdir():
                                if fp.is_file():
                                    self.assertNotIn(
                                        dummy_token,
                                        fp.read_text(encoding='utf-8', errors='replace'),
                                        f'Secret token leaked into {fp}',
                                    )

    def test_flock_auto_attach_conflict_and_fd_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            runtime_dir = base / 'run'
            log_dir = base / 'log'
            started = base / 'started'
            gate = base / 'gate'
            bg_pid_file = base / 'bg.pid'
            hook = base / 'hook.sh'
            hook.write_text(
                f"""#!/usr/bin/env bash
slow_step() {{
  # Spawn a background child to verify it does NOT inherit flock fd 9
  sleep 15 </dev/null >/dev/null 2>&1 &
  printf '%s' "$!" > {bg_pid_file!s}
  printf 'step-running\\n' > {started!s}
  while [[ ! -f {gate!s} ]]; do
    sleep 0.05
  done
}}
ui_run_step 1 1 "Slow guarded upgrade step" slow_step
""",
                encoding='utf-8',
                newline='\n',
            )

            env = self._base_env(runtime_dir, log_dir, hook, XUI_DETACH_BACKEND='setsid')
            first = subprocess.Popen(
                ['bash', str(SCRIPT_PATH), '--upgrade'],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            try:
                self.assertTrue(_wait_until(lambda: started.is_file(), timeout=8.0), 'First worker did not start')

                # 1. --status --json reports running + lock_held=true
                st_res = subprocess.run(
                    ['bash', str(SCRIPT_PATH), '--status', '--json'],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=5,
                )
                self.assertEqual(st_res.returncode, 0, st_res.stderr)
                st_json = json.loads(st_res.stdout)
                self.assertEqual(st_json['state'], 'running')
                self.assertTrue(st_json['lock_held'])

                # 2. --upgrade --no-attach fails closed with INSTALLER_BUSY
                busy_res = subprocess.run(
                    ['bash', str(SCRIPT_PATH), '--upgrade', '--no-attach'],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=5,
                )
                self.assertNotEqual(busy_res.returncode, 0)
                self.assertIn('INSTALLER_BUSY', busy_res.stderr)

                # 3. Conflicting mode (--uninstall --yes) fails closed with INSTALLER_BUSY
                conflict_res = subprocess.run(
                    ['bash', str(SCRIPT_PATH), '--uninstall', '--yes'],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=5,
                )
                self.assertNotEqual(conflict_res.returncode, 0)
                self.assertIn('INSTALLER_BUSY', conflict_res.stderr)

                # 4. Same-mode re-run (--upgrade) auto-attaches instead of launching duplicate worker
                second = subprocess.Popen(
                    ['bash', str(SCRIPT_PATH), '--upgrade'],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                )
                time.sleep(0.3)
                gate.write_text('go\n', encoding='utf-8')

                out1, err1 = first.communicate(timeout=10)
                out2, err2 = second.communicate(timeout=10)
                self.assertEqual(first.returncode, 0, err1)
                self.assertEqual(second.returncode, 0, err2)
                self.assertIn('Подключаюсь к живому выводу', out2)

                # 5. Lock is released immediately even while grandchild sleep 15 is still alive
                st_after = subprocess.run(
                    ['bash', str(SCRIPT_PATH), '--status', '--json'],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=5,
                )
                self.assertEqual(st_after.returncode, 0, st_after.stderr)
                after_json = json.loads(st_after.stdout)
                self.assertEqual(after_json['state'], 'succeeded')
                self.assertFalse(after_json['lock_held'], 'Grandchild process leaked flock fd 9!')
            finally:
                gate.write_text('go\n', encoding='utf-8')
                if first.poll() is None:
                    first.kill()
                    first.wait()
                if bg_pid_file.is_file():
                    try:
                        os.kill(int(bg_pid_file.read_text(encoding='utf-8').strip()), signal.SIGTERM)
                    except (OSError, ValueError):
                        pass

    def test_realtime_install_log_flush_and_prev_rotation(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            runtime_dir = base / 'run'
            log_dir = base / 'log'
            gate = base / 'gate'
            hook = base / 'hook.sh'
            hook.write_text(
                f"""#!/usr/bin/env bash
py_step() {{
  python3 -c 'import time; print("LIVE_LINE_FROM_PYTHON"); time.sleep(0.05)'
  while [[ ! -f {gate!s} ]]; do
    sleep 0.05
  done
}}
ui_run_step 1 1 "Realtime python flush test" py_step
""",
                encoding='utf-8',
                newline='\n',
            )

            env = self._base_env(runtime_dir, log_dir, hook, XUI_DETACH_BACKEND='setsid')
            proc = subprocess.Popen(
                ['bash', str(SCRIPT_PATH), '--upgrade'],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            install_log = log_dir / 'install.log'
            try:
                # Line MUST appear in install.log BEFORE the step finishes
                self.assertTrue(
                    _wait_until(
                        lambda: install_log.is_file()
                        and 'LIVE_LINE_FROM_PYTHON' in install_log.read_text(encoding='utf-8', errors='replace')
                        and '>>> STEP [1/1] START:' in install_log.read_text(encoding='utf-8', errors='replace'),
                        timeout=8.0,
                    ),
                    'install.log did not flush step output in real time before step completion',
                )
            finally:
                gate.write_text('go\n', encoding='utf-8')
            _, err = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, err)
            log_text = install_log.read_text(encoding='utf-8')
            self.assertIn('<<< STEP [1/1] OK', log_text)

            # Second run must rotate previous install.log to install.prev.log (0600)
            hook2 = base / 'hook2.sh'
            hook2.write_text(
                """#!/usr/bin/env bash
ui_run_step 1 1 "Second run step" true
""",
                encoding='utf-8',
                newline='\n',
            )
            env2 = self._base_env(runtime_dir, log_dir, hook2, XUI_DETACH_BACKEND='setsid')
            res2 = subprocess.run(
                ['bash', str(SCRIPT_PATH), '--upgrade'],
                capture_output=True,
                text=True,
                env=env2,
                timeout=15,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            prev_log = log_dir / 'install.prev.log'
            self.assertTrue(prev_log.is_file(), 'install.prev.log was not created on rotation')
            self.assertIn('LIVE_LINE_FROM_PYTHON', prev_log.read_text(encoding='utf-8'))
            self.assertEqual(stat.S_IMODE(prev_log.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(install_log.stat().st_mode), 0o600)

    def test_finalize_upgrade_checks_logs_preflight_json_error_and_syncs_h2flow_core(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            runtime_dir = base / 'run'
            log_dir = base / 'log'
            fake_opt = base / 'opt'
            fake_data = base / 'data'
            (fake_opt / 'panel/bin').mkdir(parents=True)
            (fake_opt / 'panel/bin/config.json').write_text('{}', encoding='utf-8')
            fake_data.mkdir(parents=True)
            (fake_data / 'xray-core-state.json').write_text(
                json.dumps({'activeProfile': 'jolymmiles-h2flow'}),
                encoding='utf-8',
            )
            switch_marker = base / 'core-switched.txt'

            fake_wrapper = base / '3xui-work-sun'
            fake_wrapper.write_text(
                f"""#!/usr/bin/env bash
if [[ "$1" == "core" && "$2" == "status" ]]; then
  printf '{{"activeProfile":"jolymmiles-h2flow","h2flowSupported":false}}\\n'
  exit 0
fi
if [[ "$1" == "core" && "$2" == "switch" ]]; then
  printf '%s' "$3" > {switch_marker!s}
  printf '{{"status":"SWITCHED","profile":"%s"}}\\n' "$3"
  exit 0
fi
if [[ "$1" == "preflight" && "$2" == "check-config" ]]; then
  printf '{{"ok":false,"errors":["inbound XHTTP-REALITY-ENC-H2FLOW requires h2Flow"]}}\\n'
  exit 1
fi
exit 0
""",
                encoding='utf-8',
                newline='\n',
            )
            fake_wrapper.chmod(0o755)

            hook = base / 'hook.sh'
            hook.write_text(
                f"""#!/usr/bin/env bash
OPT_WORK_SUN="{fake_opt!s}"
DATA_DIR="{fake_data!s}"
WRAPPER_BIN="{fake_wrapper!s}"
ui_run_step 1 1 "Preflight-проверка Xray и синхронизация порядка подписок" _finalize_upgrade_checks
""",
                encoding='utf-8',
                newline='\n',
            )

            env = self._base_env(runtime_dir, log_dir, hook, XUI_DETACH_BACKEND='setsid')
            res = subprocess.run(
                ['bash', str(SCRIPT_PATH), '--upgrade'],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(res.returncode, 1)
            self.assertTrue(switch_marker.is_file(), '_ensure_expected_xray_core_if_needed did not invoke core switch')
            self.assertEqual(switch_marker.read_text(encoding='utf-8'), 'jolymmiles-h2flow')

            install_log = (log_dir / 'install.log').read_text(encoding='utf-8')
            self.assertIn('inbound XHTTP-REALITY-ENC-H2FLOW requires h2Flow', install_log)
            self.assertIn('<<< STEP [1/1] FAIL (rc=1', install_log)

    def test_ui_run_step_preserves_stderr_across_all_modes_and_handles_closed_fd9(self):
        # Verify stderr is never swallowed by `exec 9>&-` in non-TTY, TTY, and --verbose modes.
        marker = 'PREVIEW_INSTALL_INCOMPLETE: synthetic stderr failure'
        for mode_name, extra_args, extra_env in (
            ('non-tty', ['--upgrade', '--foreground'], {'XUI_CALLER_IS_TTY': '0'}),
            ('tty', ['--upgrade', '--foreground'], {'XUI_CALLER_IS_TTY': '1'}),
            ('verbose', ['--upgrade', '--foreground', '--verbose'], {'XUI_CALLER_IS_TTY': '0'}),
            ('detached-setsid', ['--upgrade'], {'XUI_CALLER_IS_TTY': '0'}),
        ):
            with self.subTest(mode=mode_name):
                with tempfile.TemporaryDirectory() as td:
                    base = Path(td)
                    runtime_dir = base / 'run'
                    log_dir = base / 'log'
                    hook = base / 'hook.sh'
                    hook.write_text(
                        f"""#!/usr/bin/env bash
failing_stderr_step() {{
  python3 -c 'import sys; print("{marker}", file=sys.stderr); raise SystemExit(1)'
}}
ui_run_step 1 1 "Synthetic stderr failure step" failing_stderr_step
""",
                        encoding='utf-8',
                        newline='\n',
                    )
                    env = self._base_env(runtime_dir, log_dir, hook, XUI_DETACH_BACKEND='setsid', **extra_env)
                    res = subprocess.run(
                        ['bash', str(SCRIPT_PATH), *extra_args],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=15,
                    )
                    self.assertEqual(res.returncode, 1)
                    if mode_name != 'detached-setsid':
                        combined_output = (res.stdout or '') + '\n' + (res.stderr or '')
                        self.assertIn(marker, combined_output)
                    if mode_name != 'verbose':
                        install_log = (log_dir / 'install.log').read_text(encoding='utf-8')
                        self.assertIn(marker, install_log)
                        self.assertIn('<<< STEP [1/1] FAIL (rc=1', install_log)

        # Direct call when fd 9 is NOT open must succeed cleanly with zero stderr noise.
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            log_file = base / 'direct.log'
            direct_script = base / 'direct.sh'
            direct_script.write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
source <(sed '$d' "{SCRIPT_PATH!s}")
init_globals
INSTALL_LOG="{log_file!s}"
: > "${{INSTALL_LOG}}"
UI_IS_TTY=0
VERBOSE=0
ACTIVE_RUN_ID=""
ok_step() {{
  printf 'DIRECT_STDOUT_OK\\n'
  printf 'DIRECT_STDERR_OK\\n' >&2
}}
ui_run_step 1 1 "Direct closed fd9 check" ok_step
""",
                encoding='utf-8',
                newline='\n',
            )
            direct_res = subprocess.run(
                ['bash', str(direct_script)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(direct_res.returncode, 0, direct_res.stderr)
            self.assertEqual(direct_res.stderr.strip(), '')
            log_text = log_file.read_text(encoding='utf-8')
            self.assertIn('DIRECT_STDOUT_OK', log_text)
            self.assertIn('DIRECT_STDERR_OK', log_text)


if __name__ == '__main__':
    unittest.main()
