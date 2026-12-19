import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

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

            # Generated launcher must be valid bash syntax
            syntax_check = subprocess.run(
                ["bash", "-n", str(launcher_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(syntax_check.returncode, 0, syntax_check.stderr)

            # zotero-sync.service waits for rclone-google-drive.service and checks target folder
            sync_service_text = sync_service_path.read_text(encoding="utf-8")
            self.assertIn("rclone-google-drive.service", sync_service_text)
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
            drive_dir = fake_home / "Google Drive" / "zoterodb"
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
                    ["systemctl", "--user", "daemon-reload"],
                    ["systemctl", "--user", "enable", "zotero-sync.service"],
                    ["systemctl", "--user", "enable", "--now", "zotero-sync.timer"],
                    ["systemctl", "--user", "enable", "--now", "zotero-sync-watch.service"],
                ],
            )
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
                target_folder=str(fake_home / "Google Drive" / "zoterodb"),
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


if __name__ == "__main__":
    unittest.main()
