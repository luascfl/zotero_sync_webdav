import contextlib
import io
import os
import shlex
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import zotero_i18n as i18n
import zotero_sync_webdav as zsync


class SetupAutostartLauncherTests(unittest.TestCase):
    """Verify the pure-Python systemd generator and no-copy launcher contract."""

    def test_legacy_shell_installer_is_removed(self):
        self.assertFalse(hasattr(zsync, "SETUP_AUTOSTART_SHELL"))

    def test_generate_autostart_units_writes_launcher_and_systemd_units_without_copying_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            source_script = Path(zsync.__file__).resolve()

            generated = zsync.generate_autostart_units(
                home_dir=fake_home,
                source_script=source_script,
                python_bin="/usr/bin/python3",
            )

            launcher_path = generated["launcher"]
            sync_service_path = generated["sync_service"]
            sync_timer_path = generated["sync_timer"]
            watch_service_path = generated["watch_service"]

            self.assertEqual(launcher_path, fake_home / ".local" / "bin" / "run_zotero_sync.sh")
            self.assertEqual(
                sync_service_path,
                fake_home / ".config" / "systemd" / "user" / "zotero-sync.service",
            )
            self.assertEqual(
                sync_timer_path,
                fake_home / ".config" / "systemd" / "user" / "zotero-sync.timer",
            )
            self.assertEqual(
                watch_service_path,
                fake_home / ".config" / "systemd" / "user" / "zotero-sync-watch.service",
            )

            # No-copy contract: zotero_sync_webdav.py is not copied into ~/.local/bin
            self.assertFalse((fake_home / ".local" / "bin" / source_script.name).exists())
            self.assertEqual(stat.S_IMODE(os.stat(launcher_path).st_mode), 0o755)

            launcher_text = launcher_path.read_text(encoding="utf-8")
            self.assertIn(str(source_script), launcher_text)
            self.assertIn("/usr/bin/python3", launcher_text)
            self.assertIn('exec "$PYTHON_BIN" "$SOURCE_SCRIPT" "$@"', launcher_text)
            self.assertNotIn('source "$ENV_FILE"', launcher_text)
            self.assertNotIn('. "$ENV_FILE"', launcher_text)

            # Generated launcher must be valid bash syntax
            syntax_check = subprocess.run(
                ["bash", "-n", str(launcher_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(syntax_check.returncode, 0, syntax_check.stderr)

            # zotero-sync.service defaults to network-online.target only and checks target folder
            sync_service_text = sync_service_path.read_text(encoding="utf-8")
            self.assertIn("After=network-online.target\n", sync_service_text)
            self.assertIn("Wants=network-online.target\n", sync_service_text)
            self.assertIn("ZOTERO_SYNC_TARGET_FOLDER", sync_service_text)
            self.assertIn(f"ExecStart={launcher_path}", sync_service_text)
            for legacy_token in ("webdav-koofr", "gio", "secret-tool"):
                self.assertNotIn(legacy_token, sync_service_text)

            # Timer and watch service contents
            timer_text = sync_timer_path.read_text(encoding="utf-8")
            self.assertIn("OnCalendar=*-*-* 0/2:00:00", timer_text)
            self.assertIn("WantedBy=timers.target", timer_text)

            watch_text = watch_service_path.read_text(encoding="utf-8")
            self.assertIn(f"ExecStart={launcher_path} watch-zotero", watch_text)
            self.assertIn("Restart=always", watch_text)

    def test_run_setup_autostart_mode_reuses_env_stages_assets_and_returns_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            drive_dir = fake_home / "sync_folder"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="987654",
                api_key="secret-token",
                target_folder=str(drive_dir),
            )
            original_env_text = env_file.read_text(encoding="utf-8")

            with (
                patch.object(zsync, "stage_desktop_recognizer_assets") as mock_stage,
                patch.object(
                    zsync.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=0),
                ) as mock_run,
            ):
                rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)

            self.assertEqual(rc, 0)
            mock_stage.assert_called_once_with(home_dir=fake_home)
            self.assertEqual(env_file.read_text(encoding="utf-8"), original_env_text)
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)

            commands = [call.args[0] for call in mock_run.call_args_list]
            self.assertEqual(
                commands,
                [
                    ["systemctl", "--user", "show-environment"],
                    ["systemctl", "--user", "daemon-reload"],
                    ["systemctl", "--user", "enable", "zotero-sync.service"],
                    ["systemctl", "--user", "enable", "--now", "zotero-sync.timer"],
                    ["systemctl", "--user", "enable", "--now", "zotero-sync-watch.service"],
                ],
            )
            for call in mock_run.call_args_list:
                self.assertTrue(call.kwargs.get("capture_output"))
                self.assertTrue(call.kwargs.get("text"))
                self.assertFalse(call.kwargs.get("check", True))
            # No legacy webdav-koofr.service unit created
            self.assertFalse(
                (fake_home / ".config" / "systemd" / "user" / "webdav-koofr.service").exists()
            )

    def test_run_setup_autostart_mode_returns_nonzero_without_system_exit_on_systemctl_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="987654",
                api_key="secret-token",
                target_folder=str(fake_home / "sync_folder"),
            )

            with (
                patch.object(zsync, "stage_desktop_recognizer_assets"),
                patch.object(
                    zsync.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=23),
                ),
            ):
                rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)

            self.assertEqual(rc, 23)

    def test_run_setup_autostart_mode_requires_explicit_library_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            fake_tty = type("_FakeTTY", (), {"isatty": lambda self: True})()
            with (
                patch.dict(os.environ, {}, clear=False),
                patch.object(Path, "cwd", return_value=fake_home),
                patch.object(zsync, "PROJECT_ENV_FILE", fake_home / ".nonexistent_project.env"),
                patch.object(zsync.sys, "stdin", fake_tty),
                patch("builtins.input", side_effect=["", ""]),
                patch.object(zsync.getpass, "getpass", return_value="secret-key"),
            ):
                os.environ.pop("ZOTERO_ENV_FILE", None)
                os.environ.pop("ZOTERO_LIBRARY_ID", None)
                os.environ.pop("ZOTERO_API_KEY", None)
                os.environ.pop("ZOTERO_SYNC_TARGET_FOLDER", None)
                rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)

            self.assertEqual(rc, 1)
            self.assertFalse(
                (fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env").exists()
            )

    def test_launcher_does_not_execute_command_substitution_in_env_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            canary_file = fake_home / "canary_created"
            backtick_canary = fake_home / "backtick_canary_created"
            target_folder = f"{fake_home}/drive/$(touch {canary_file})/`touch {backtick_canary}`"

            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="123456",
                api_key="inert-test-key",
                target_folder=target_folder,
            )

            stub_python = fake_home / "stub_python.sh"
            stub_python.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            os.chmod(stub_python, 0o755)

            generated = zsync.generate_autostart_units(
                home_dir=fake_home,
                source_script=Path(zsync.__file__).resolve(),
                python_bin=str(stub_python),
            )

            subprocess.run(
                [str(generated["launcher"])],
                env={"HOME": str(fake_home), "PATH": os.environ["PATH"]},
                check=True,
            )

            self.assertFalse(canary_file.exists())
            self.assertFalse(backtick_canary.exists())

            # Both Python env readers must preserve the exact literal target_folder
            parsed = zsync._parse_env_file_values(env_file)
            self.assertEqual(parsed["ZOTERO_SYNC_TARGET_FOLDER"], target_folder)

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ZOTERO_SYNC_TARGET_FOLDER", None)
                zsync.load_env_file(env_file, override=True)
                self.assertEqual(os.environ.get("ZOTERO_SYNC_TARGET_FOLDER"), target_folder)

    def test_env_serialization_round_trips_special_characters(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "zotero_sync.env"
            target_folder = '/tmp/My Sync Drive/O\'Brien "docs" $HOME `id` \\path\\sub'

            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="123456",
                api_key="inert_test-key.1",
                target_folder=target_folder,
                library_type="group",
            )

            raw_content = env_file.read_text(encoding="utf-8")
            self.assertIn(r"\$HOME", raw_content)
            self.assertIn(r"\`id\`", raw_content)

            parsed = zsync._parse_env_file_values(env_file)
            self.assertEqual(parsed["ZOTERO_LIBRARY_ID"], "123456")
            self.assertEqual(parsed["ZOTERO_LIBRARY_TYPE"], "group")
            self.assertEqual(parsed["ZOTERO_API_KEY"], "inert_test-key.1")
            self.assertEqual(parsed["ZOTERO_SYNC_TARGET_FOLDER"], target_folder)

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ZOTERO_SYNC_TARGET_FOLDER", None)
                zsync.load_env_file(env_file, override=True)
                self.assertEqual(os.environ.get("ZOTERO_SYNC_TARGET_FOLDER"), target_folder)

    def test_write_zotero_env_file_expands_leading_tilde_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake_home"
            fake_home.mkdir()
            env_file = Path(tmp) / "zotero_sync.env"

            cases = [
                ("~", str(fake_home)),
                ("~/Google Drive/zoterodb", str(fake_home / "Google Drive" / "zoterodb")),
                ("  ~/Google Drive/zoterodb \n", str(fake_home / "Google Drive" / "zoterodb")),
                ("~/drive/$HOME/docs", f"{fake_home}/drive/$HOME/docs"),
                ("/abs/path/with/~tilde", "/abs/path/with/~tilde"),
            ]

            with patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False):
                for raw_target, expected_target in cases:
                    with self.subTest(raw_target=raw_target):
                        zsync.write_zotero_env_file(
                            env_file=env_file,
                            library_id="123456",
                            api_key="inert_test-key.1",
                            target_folder=raw_target,
                        )
                        parsed = zsync._parse_env_file_values(env_file)
                        self.assertEqual(parsed["ZOTERO_SYNC_TARGET_FOLDER"], expected_target)

                        os.environ.pop("ZOTERO_SYNC_TARGET_FOLDER", None)
                        zsync.load_env_file(env_file, override=True)
                        self.assertEqual(
                            os.environ.get("ZOTERO_SYNC_TARGET_FOLDER"),
                            expected_target,
                        )

    def test_prompt_and_validate_bootstrap_credentials_normalizes_tilde_target_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake_home"
            fake_home.mkdir()
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            expected_target = str(fake_home / "Google Drive" / "zoterodb")

            with (
                patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False),
                patch.object(zsync, "_is_interactive_stdin", return_value=True),
                patch("builtins.input", side_effect=["123456", "~/Google Drive/zoterodb", ""]),
                patch.object(zsync, "_prompt_secret", return_value="valid-api-key"),
                patch.object(zsync, "_validate_zotero_credentials", return_value=(True, "")),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                saved_ok, validated_ok, saved_values = (
                    zsync._prompt_and_validate_bootstrap_credentials(env_file=env_file)
                )

            self.assertTrue(saved_ok)
            self.assertTrue(validated_ok)
            self.assertEqual(saved_values["ZOTERO_SYNC_TARGET_FOLDER"], expected_target)
            parsed = zsync._parse_env_file_values(env_file)
            self.assertEqual(parsed["ZOTERO_SYNC_TARGET_FOLDER"], expected_target)

    def test_render_sync_service_unit_exec_start_pre_expands_tilde_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake_home"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            regular_file = fake_home / "not_a_dir.txt"
            regular_file.write_text("hello", encoding="utf-8")
            canary_file = fake_home / "exec_start_pre_canary"

            unit_text = zsync.render_sync_service_unit(
                launcher_path=fake_home / ".local" / "bin" / "run_zotero_sync.sh",
                bin_dir=fake_home / ".local" / "bin",
            )
            exec_pre_lines = [
                line.removeprefix("ExecStartPre=")
                for line in unit_text.splitlines()
                if line.startswith("ExecStartPre=")
            ]
            self.assertEqual(len(exec_pre_lines), 1)
            exec_pre_cmd = exec_pre_lines[0]
            # Avoid systemd specifier (%), env-var ($), and C-escape (\) pitfalls in ExecStartPre
            self.assertNotIn("%", exec_pre_cmd)
            self.assertNotIn("$", exec_pre_cmd)
            self.assertNotIn("\\", exec_pre_cmd)

            argv = shlex.split(exec_pre_cmd)
            base_env = {"HOME": str(fake_home), "PATH": os.environ["PATH"]}

            for target_val in ("~", "~/Google Drive/zoterodb", str(drive_dir)):
                with self.subTest(valid_target=target_val):
                    res = subprocess.run(
                        argv,
                        env={**base_env, "ZOTERO_SYNC_TARGET_FOLDER": target_val},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)

            for invalid_target in (
                "~/missing_drive_folder",
                str(fake_home / "missing_abs_folder"),
                str(regular_file),
                "",
                "$HOME",
                f"$(touch {canary_file})",
                f"`touch {canary_file}`",
            ):
                with self.subTest(invalid_target=invalid_target):
                    res = subprocess.run(
                        argv,
                        env={**base_env, "ZOTERO_SYNC_TARGET_FOLDER": invalid_target},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0)

            res_unset = subprocess.run(
                argv,
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_unset.returncode, 0)
            self.assertFalse(canary_file.exists())

    def test_write_zotero_env_file_validates_credential_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "zotero_sync.env"
            valid_target = str(Path(tmp) / "drive")

            for bad_lib_id in ("", "abc", "123; touch /tmp/x", "123 456", "123\n456", "²"):
                with self.subTest(bad_lib_id=bad_lib_id):
                    with self.assertRaises(ValueError):
                        zsync.write_zotero_env_file(
                            env_file=env_file,
                            library_id=bad_lib_id,
                            api_key="valid-key",
                            target_folder=valid_target,
                        )

            for bad_lib_type in ("admin", "user;id", "user\ngroup", "users"):
                with self.subTest(bad_lib_type=bad_lib_type):
                    with self.assertRaises(ValueError):
                        zsync.write_zotero_env_file(
                            env_file=env_file,
                            library_id="123456",
                            api_key="valid-key",
                            target_folder=valid_target,
                            library_type=bad_lib_type,
                        )

            for bad_api_key in (
                "",
                "   ",
                "key with spaces",
                "key\nFOO=bar",
                "key$(touch /tmp/x)",
                "key`touch /tmp/x`",
                "key;id",
                "key|id",
                'key"quote',
                "key'quote",
                "key\\slash",
            ):
                with self.subTest(bad_api_key=bad_api_key):
                    with self.assertRaises(ValueError):
                        zsync.write_zotero_env_file(
                            env_file=env_file,
                            library_id="123456",
                            api_key=bad_api_key,
                            target_folder=valid_target,
                        )

            self.assertFalse(env_file.exists())

    def test_setup_autostart_cli_exposes_dry_run_and_rejects_unknown_flags(self):
        parser = zsync.build_cli_parser()

        help_out = io.StringIO()
        with contextlib.redirect_stdout(help_out):
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["setup-autostart", "--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("--dry-run", help_out.getvalue())

        default_args = parser.parse_args(["setup-autostart"])
        self.assertEqual(default_args.command, "setup-autostart")
        self.assertFalse(default_args.dry_run)

        dry_args = parser.parse_args(["setup-autostart", "--dry-run"])
        self.assertEqual(dry_args.command, "setup-autostart")
        self.assertTrue(dry_args.dry_run)

        err_out = io.StringIO()
        with contextlib.redirect_stderr(err_out):
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["setup-autostart", "--dryrun"])
        self.assertNotEqual(cm.exception.code, 0)
        self.assertIn("--dryrun", err_out.getvalue())

    def test_main_dispatches_setup_autostart_dry_run_flag(self):
        with patch.object(zsync, "run_setup_autostart_mode", return_value=0) as setup_mock:
            rc = zsync.main(["setup-autostart"])
        self.assertEqual(rc, 0)
        setup_mock.assert_called_once_with(dry_run=False)

        with patch.object(zsync, "run_setup_autostart_mode", return_value=0) as setup_mock:
            rc = zsync.main(["setup-autostart", "--dry-run"])
        self.assertEqual(rc, 0)
        setup_mock.assert_called_once_with(dry_run=True)

    def test_run_setup_autostart_mode_supports_dry_run_and_rejects_unknown_extra_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="987654",
                api_key="secret-token",
                target_folder=str(fake_home / "sync_folder"),
            )

            # Reject unknown flag directly before any file or systemd mutations
            err_out = io.StringIO()
            with (
                patch.object(zsync, "stage_desktop_recognizer_assets") as mock_stage,
                patch.object(zsync, "generate_autostart_units") as mock_gen,
                patch.object(zsync.subprocess, "run") as mock_run,
                contextlib.redirect_stderr(err_out),
            ):
                rc = zsync.run_setup_autostart_mode(["--dryrun"], home_dir=fake_home)

            self.assertNotEqual(rc, 0)
            self.assertIn("--dryrun", err_out.getvalue())
            mock_stage.assert_not_called()
            mock_gen.assert_not_called()
            mock_run.assert_not_called()

            # Both dry_run=True keyword and legacy ["--dry-run"] list simulate without mutating
            for call_kwargs in (
                {"extra_args": None, "dry_run": True},
                {"extra_args": ["--dry-run"], "dry_run": False},
            ):
                with self.subTest(call_kwargs=call_kwargs):
                    out = io.StringIO()
                    with (
                        patch.object(zsync, "stage_desktop_recognizer_assets") as mock_stage,
                        patch.object(zsync, "generate_autostart_units") as mock_gen,
                        patch.object(zsync.subprocess, "run") as mock_run,
                        contextlib.redirect_stdout(out),
                    ):
                        rc = zsync.run_setup_autostart_mode(
                            call_kwargs["extra_args"],
                            dry_run=call_kwargs["dry_run"],
                            home_dir=fake_home,
                        )
                    self.assertEqual(rc, 0)
                    self.assertIn("--dry-run", out.getvalue())
                    mock_stage.assert_not_called()
                    mock_gen.assert_not_called()
                    mock_run.assert_not_called()

    def test_render_sync_service_unit_wires_optional_mount_unit_only_when_set(self):
        launcher = Path("/tmp/fake/.local/bin/run_zotero_sync.sh")
        bin_dir = Path("/tmp/fake/.local/bin")

        without_mount = zsync.render_sync_service_unit(launcher, bin_dir)
        self.assertIn("After=network-online.target\n", without_mount)
        self.assertIn("Wants=network-online.target\n", without_mount)

        with_mount = zsync.render_sync_service_unit(launcher, bin_dir, mount_unit="my-cloud.service")
        self.assertIn("After=network-online.target my-cloud.service\n", with_mount)
        self.assertIn("Wants=network-online.target my-cloud.service\n", with_mount)

        with self.assertRaises(ValueError):
            zsync.render_sync_service_unit(launcher, bin_dir, mount_unit="bad unit; id")

    def test_write_zotero_env_file_preserves_unrelated_keys_and_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "zotero_sync.env"
            env_file.write_text(
                "# User custom configuration\n"
                "ZOTERO_LIBRARY_ID=111\n"
                "ZOTERO_API_KEY=old-key\n"
                'ZOTERO_SYNC_TARGET_FOLDER="/old/folder"\n'
                "ZOTERO_LOG_RETENTION_DAYS=30\n"
                'CUSTOM_USER_VAR="keep-me"\n',
                encoding="utf-8",
            )

            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="222",
                api_key="new-key",
                target_folder="/new/folder",
                library_type="user",
                mount_unit="nextcloud-mount.service",
                preserve_existing=True,
            )

            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
            text = env_file.read_text(encoding="utf-8")
            self.assertIn("# User custom configuration", text)
            self.assertIn("ZOTERO_LOG_RETENTION_DAYS=30", text)
            self.assertIn('CUSTOM_USER_VAR="keep-me"', text)
            self.assertIn("ZOTERO_LIBRARY_ID=222", text)
            self.assertIn("ZOTERO_API_KEY=new-key", text)
            self.assertIn('ZOTERO_SYNC_TARGET_FOLDER="/new/folder"', text)
            self.assertIn("ZOTERO_MOUNT_UNIT=nextcloud-mount.service", text)

    def test_run_setup_autostart_mode_skips_systemd_gracefully_when_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="987654",
                api_key="secret-token",
                target_folder=str(fake_home / "sync_folder"),
            )

            out = io.StringIO()
            with (
                patch.object(zsync, "stage_desktop_recognizer_assets"),
                patch.object(zsync.sys, "platform", "darwin"),
                contextlib.redirect_stdout(out),
            ):
                rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)
            self.assertEqual(rc, 0)
            self.assertIn("Skipping systemd installation", out.getvalue())
            self.assertIn("LaunchAgent", out.getvalue())

            out_missing = io.StringIO()
            with (
                patch.object(zsync, "stage_desktop_recognizer_assets"),
                patch.object(zsync.sys, "platform", "linux"),
                patch.object(zsync.subprocess, "run", side_effect=FileNotFoundError("systemctl")),
                contextlib.redirect_stdout(out_missing),
            ):
                rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)
            self.assertEqual(rc, 0)
            self.assertIn("Skipping systemd installation", out_missing.getvalue())
            self.assertIn("Manual and scheduled execution options", out_missing.getvalue())
            self.assertFalse((fake_home / ".local" / "bin" / "run_zotero_sync.sh").exists())
            self.assertFalse((fake_home / ".config" / "systemd" / "user").exists())

            out_bus_unavailable = io.StringIO()
            bus_err = SimpleNamespace(
                returncode=1,
                stdout="",
                stderr="Failed to connect to bus: No medium found\n",
            )
            with (
                patch.object(zsync, "stage_desktop_recognizer_assets"),
                patch.object(zsync.sys, "platform", "linux"),
                patch.object(zsync.subprocess, "run", return_value=bus_err) as mock_run,
                contextlib.redirect_stdout(out_bus_unavailable),
            ):
                rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)
            self.assertEqual(rc, 0)
            self.assertIn(i18n.t("setup.skip_systemd_unavailable"), out_bus_unavailable.getvalue())
            self.assertIn("Manual and scheduled execution options", out_bus_unavailable.getvalue())
            self.assertEqual(
                [call.args[0] for call in mock_run.call_args_list],
                [["systemctl", "--user", "show-environment"]],
            )
            self.assertFalse((fake_home / ".local" / "bin" / "run_zotero_sync.sh").exists())
            self.assertFalse((fake_home / ".config" / "systemd" / "user").exists())

    def test_run_setup_autostart_mode_captures_stderr_for_daemon_reload_bus_unavailable_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="987654",
                api_key="secret-token",
                target_folder=str(fake_home / "sync_folder"),
            )

            responses = [
                SimpleNamespace(returncode=0, stdout="", stderr=""),
                SimpleNamespace(
                    returncode=1,
                    stdout="",
                    stderr="System has not been booted with systemd as init system (PID 1). Can't operate.\n",
                ),
            ]
            out = io.StringIO()
            with (
                patch.object(zsync, "stage_desktop_recognizer_assets"),
                patch.object(zsync.sys, "platform", "linux"),
                patch.object(zsync.subprocess, "run", side_effect=responses) as mock_run,
                contextlib.redirect_stdout(out),
            ):
                rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)

            self.assertEqual(rc, 0)
            self.assertIn(i18n.t("setup.skip_systemd_unavailable"), out.getvalue())
            self.assertIn("Manual and scheduled execution options", out.getvalue())
            self.assertEqual(
                [call.args[0] for call in mock_run.call_args_list],
                [
                    ["systemctl", "--user", "show-environment"],
                    ["systemctl", "--user", "daemon-reload"],
                ],
            )
            self.assertTrue(mock_run.call_args_list[1].kwargs.get("capture_output"))
            self.assertTrue(mock_run.call_args_list[1].kwargs.get("text"))

    def test_render_launcher_script_localizes_and_safely_quotes_error_messages(self):
        self.addCleanup(i18n.set_lang, None)

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            missing_source = fake_home / "missing_zotero_sync_webdav.py"

            for lang, expected_env_msg, expected_script_msg in (
                ("en", "Configuration file not found", "Source script not found"),
                ("pt-BR", "Arquivo de configuração não encontrado", "Script fonte não encontrado"),
            ):
                with self.subTest(lang=lang):
                    i18n.set_lang(lang)
                    rendered = zsync.render_launcher_script(missing_source, "/usr/bin/python3")
                    launcher_path = fake_home / f"run_zotero_sync_{lang}.sh"
                    launcher_path.write_text(rendered, encoding="utf-8")
                    os.chmod(launcher_path, 0o755)

                    syntax_check = subprocess.run(
                        ["bash", "-n", str(launcher_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(syntax_check.returncode, 0, syntax_check.stderr)

                    # Missing env file error message
                    res_missing_env = subprocess.run(
                        [str(launcher_path)],
                        env={"HOME": str(fake_home), "PATH": os.environ["PATH"]},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res_missing_env.returncode, 1)
                    self.assertIn(expected_env_msg, res_missing_env.stderr)

                    # Create env file so script missing error is exercised
                    env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
                    env_file.parent.mkdir(parents=True, exist_ok=True)
                    env_file.write_text("ZOTERO_LIBRARY_ID=123\n", encoding="utf-8")
                    try:
                        res_missing_script = subprocess.run(
                            [str(launcher_path)],
                            env={"HOME": str(fake_home), "PATH": os.environ["PATH"]},
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(res_missing_script.returncode, 1)
                        self.assertIn(expected_script_msg, res_missing_script.stderr)
                    finally:
                        env_file.unlink()

            # Special shell characters in localized strings must remain inert and valid bash
            canary = fake_home / "i18n_injection_canary"
            tricky_msg = f"Can't find \"config\" %s \\n $(touch {canary}) `touch {canary}`"
            with patch.object(zsync.i18n, "t", return_value=tricky_msg):
                rendered_tricky = zsync.render_launcher_script(missing_source, "/usr/bin/python3")
            tricky_launcher = fake_home / "run_zotero_sync_tricky.sh"
            tricky_launcher.write_text(rendered_tricky, encoding="utf-8")
            os.chmod(tricky_launcher, 0o755)

            syntax_tricky = subprocess.run(
                ["bash", "-n", str(tricky_launcher)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(syntax_tricky.returncode, 0, syntax_tricky.stderr)

            res_tricky = subprocess.run(
                [str(tricky_launcher)],
                env={"HOME": str(fake_home), "PATH": os.environ["PATH"]},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_tricky.returncode, 1)
            self.assertIn(tricky_msg, res_tricky.stderr)
            self.assertFalse(canary.exists())

    def test_os_aware_default_zotero_paths_and_runtime_env_overrides(self):
        fake_home = Path("/tmp/synthetic-home")
        self.assertEqual(
            zsync.resolve_default_zotero_storage_dir("linux", fake_home),
            str(fake_home / "Zotero" / "storage"),
        )
        self.assertEqual(
            zsync.resolve_default_zotero_storage_dir("darwin", fake_home),
            str(fake_home / "Zotero" / "storage"),
        )
        self.assertEqual(
            zsync.resolve_default_zotero_storage_dir("win32", fake_home),
            str(fake_home / "Zotero" / "storage"),
        )

        self.assertEqual(
            zsync.resolve_default_zotero_profile_root("linux", fake_home),
            fake_home / ".zotero" / "zotero",
        )
        self.assertEqual(
            zsync.resolve_default_zotero_profile_root("darwin", fake_home),
            fake_home / "Library" / "Application Support" / "Zotero",
        )
        self.assertEqual(
            zsync.resolve_default_zotero_profile_root(
                "win32", fake_home, env={"APPDATA": "/tmp/win-appdata"}
            ),
            Path("/tmp/win-appdata") / "Zotero" / "Zotero",
        )
        self.assertEqual(
            zsync.resolve_default_zotero_profile_root("win32", fake_home, env={}),
            fake_home / "AppData" / "Roaming" / "Zotero" / "Zotero",
        )

        with tempfile.TemporaryDirectory() as tmp:
            custom_storage = str(Path(tmp) / "custom_storage")
            custom_profile = str(Path(tmp) / "custom_profiles")
            env_file = Path(tmp) / "override.env"
            env_file.write_text(
                "ZOTERO_LIBRARY_ID=123456\n"
                "ZOTERO_API_KEY=test-key\n"
                f'ZOTERO_SYNC_TARGET_FOLDER="{tmp}"\n'
                f'ZOTERO_STORAGE_DIR="{custom_storage}"\n'
                f'ZOTERO_PROFILE_ROOT="{custom_profile}"\n',
                encoding="utf-8",
            )
            orig_state = (
                zsync.LIBRARY_ID,
                zsync.LIBRARY_TYPE,
                zsync.API_KEY,
                zsync.TARGET_FOLDER_RAW,
                zsync.TARGET_FOLDER,
                zsync.LOCAL_COPY_DIR,
                zsync.ZOTERO_PROFILE_ROOT,
                zsync.ZOTERO_MOUNT_UNIT,
                zsync._config_loaded,
            )
            try:
                zsync._config_loaded = False
                with patch.dict(os.environ, {"ZOTERO_ENV_FILE": str(env_file)}, clear=False):
                    zsync.load_config()
                    self.assertEqual(zsync.LOCAL_COPY_DIR, custom_storage)
                    self.assertEqual(zsync.ZOTERO_PROFILE_ROOT, Path(custom_profile))
            finally:
                (
                    zsync.LIBRARY_ID,
                    zsync.LIBRARY_TYPE,
                    zsync.API_KEY,
                    zsync.TARGET_FOLDER_RAW,
                    zsync.TARGET_FOLDER,
                    zsync.LOCAL_COPY_DIR,
                    zsync.ZOTERO_PROFILE_ROOT,
                    zsync.ZOTERO_MOUNT_UNIT,
                    zsync._config_loaded,
                ) = orig_state


if __name__ == "__main__":
    unittest.main()
