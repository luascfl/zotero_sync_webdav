import contextlib
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import zotero_sync_webdav as zsync


class BootstrapTests(unittest.TestCase):
    """Verify run_bootstrap credential protection, unit installation, and post-install summary."""

    def _run_bootstrap_isolated(
        self,
        *,
        fake_home: Path,
        fake_cwd: Path,
        inputs: list[str],
        api_key: str,
        timer_post_install: str = "active",
        watcher_post_install: str = "enabled",
    ) -> str:
        installed = {"done": False}

        def fake_subprocess_run(cmd, *args, **kwargs):
            if cmd[:3] == ["systemctl", "--user", "is-active"]:
                unit = cmd[3]
                if unit == "rclone-google-drive.service":
                    return SimpleNamespace(returncode=0, stdout="active\n", stderr="")
                if unit == "zotero-sync.timer":
                    state = timer_post_install if installed["done"] else "inactive"
                    return SimpleNamespace(
                        returncode=0 if state == "active" else 3,
                        stdout=f"{state}\n",
                        stderr="",
                    )
            if cmd[:3] == ["systemctl", "--user", "is-enabled"]:
                unit = cmd[3]
                if unit == "zotero-sync-watch.service":
                    state = watcher_post_install if installed["done"] else "disabled"
                    return SimpleNamespace(
                        returncode=0 if state == "enabled" else 1,
                        stdout=f"{state}\n",
                        stderr="",
                    )
            if cmd[:2] == ["systemctl", "--user"]:
                if cmd[2] == "enable" and "zotero-sync-watch.service" in cmd:
                    installed["done"] = True
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_which(cmd):
            # Explicitly absent: gio and secret-tool
            if cmd in ("gio", "secret-tool"):
                return None
            if cmd in ("python3", "rclone", "pdftotext", "zotero"):
                return f"/usr/bin/{cmd}"
            return None

        fake_zot_instance = MagicMock()
        fake_zot_instance.key_info.return_value = {"key": api_key}

        buf = io.StringIO()
        fake_tty = io.StringIO()
        fake_tty.isatty = lambda: True  # type: ignore[method-assign]
        old_cwd = os.getcwd()
        try:
            os.chdir(fake_cwd)
            with (
                patch.object(Path, "home", return_value=fake_home),
                patch.object(zsync.sys, "stdin", fake_tty),
                patch.object(zsync.shutil, "which", side_effect=fake_which),
                patch.object(zsync.subprocess, "run", side_effect=fake_subprocess_run),
                patch("builtins.input", side_effect=inputs),
                patch.object(zsync.getpass, "getpass", return_value=api_key) as mock_getpass,
                patch("pyzotero.zotero.Zotero", return_value=fake_zot_instance),
                patch.object(zsync, "stage_desktop_recognizer_assets"),
                contextlib.redirect_stdout(buf),
            ):
                zsync.run_bootstrap()
                self._last_getpass_mock = mock_getpass
        finally:
            os.chdir(old_cwd)
        return buf.getvalue()

    def test_bootstrap_masks_api_key_writes_0600_config_only_and_prints_success_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", ""],
                api_key="super-secret-api-key",
                timer_post_install="active",
                watcher_post_install="enabled",
            )

            self._last_getpass_mock.assert_called_once()
            self.assertNotIn("super-secret-api-key", output)
            self.assertIn("Tudo configurado!", output)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            self.assertTrue(env_file.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
            # Must NOT create ./.env in working directory
            self.assertFalse((fake_cwd / ".env").exists())

            env_text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=5551234", env_text)
            self.assertIn("ZOTERO_API_KEY=super-secret-api-key", env_text)
            self.assertIn(f'ZOTERO_SYNC_TARGET_FOLDER="{drive_dir}"', env_text)

            systemd_dir = fake_home / ".config" / "systemd" / "user"
            self.assertTrue((fake_home / ".local" / "bin" / "run_zotero_sync.sh").is_file())
            self.assertTrue((systemd_dir / "zotero-sync.service").is_file())
            self.assertTrue((systemd_dir / "zotero-sync.timer").is_file())
            self.assertTrue((systemd_dir / "zotero-sync-watch.service").is_file())
            self.assertFalse((systemd_dir / "webdav-koofr.service").exists())

    def test_bootstrap_summary_fails_when_timer_remains_inactive(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", ""],
                api_key="secret-key",
                timer_post_install="inactive",
                watcher_post_install="enabled",
            )

            self.assertIn("Há itens pendentes acima", output)
            self.assertNotIn("Tudo configurado!", output)

    def test_bootstrap_summary_fails_when_watcher_remains_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", ""],
                api_key="secret-key",
                timer_post_install="active",
                watcher_post_install="disabled",
            )

            self.assertIn("Há itens pendentes acima", output)
            self.assertNotIn("Tudo configurado!", output)

    def test_bootstrap_rejects_empty_library_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["", ""],
                api_key="secret-key",
            )

            self.assertIn("ZOTERO_LIBRARY_ID é obrigatório", output)
            self.assertIn("Há itens pendentes acima", output)
            self.assertFalse(
                (fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env").exists()
            )
            self.assertFalse((fake_cwd / ".env").exists())

    def test_no_hardcoded_personal_library_id_in_source(self):
        source = Path(zsync.__file__).read_text(encoding="utf-8")
        self.assertNotIn("10830189", source)


if __name__ == "__main__":
    unittest.main()
