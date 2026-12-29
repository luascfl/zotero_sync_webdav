import contextlib
import importlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import zotero_i18n as i18n
import zotero_sync_webdav as zsync


class BootstrapTests(unittest.TestCase):
    """Verify run_bootstrap credential protection, unit installation, idempotency, and summary."""

    def _run_bootstrap_isolated(
        self,
        *,
        fake_home: Path,
        fake_cwd: Path,
        inputs: list[str] | object = (),
        api_key: str = "secret-key",
        api_keys: list[str] | None = None,
        timer_post_install: str = "active",
        watcher_post_install: str = "enabled",
        timer_initial: str = "inactive",
        watcher_initial: str = "disabled",
        mount_unit_states: dict[str, str] | None = None,
        rclone_state: str | None = None,
        systemd_available: bool = True,
        has_rclone: bool = False,
        has_zotero: bool = True,
        missing_py_modules: set[str] | None = None,
        zotero_key_info_side_effect=None,
        is_tty: bool = True,
        env_overrides: dict[str, str] | None = None,
        via_main: bool = False,
        reconfigure: bool = False,
    ) -> str:
        installed = {"done": False}
        missing_mods = set(missing_py_modules or ())
        mount_states = dict(mount_unit_states or {})
        if rclone_state is not None and "rclone-google-drive.service" not in mount_states:
            mount_states["rclone-google-drive.service"] = rclone_state
        real_import_module = importlib.import_module

        def fake_import_module(name, package=None):
            if name in missing_mods:
                raise ModuleNotFoundError(f"No module named {name!r}", name=name)
            return real_import_module(name, package=package)

        def fake_subprocess_run(cmd, *args, **kwargs):
            if not systemd_available and cmd[:2] == ["systemctl", "--user"]:
                raise FileNotFoundError("systemctl")
            if cmd[:3] == ["systemctl", "--user", "show-environment"]:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if cmd[:3] == ["systemctl", "--user", "is-active"]:
                unit = cmd[3]
                if unit == "zotero-sync.timer":
                    state = timer_post_install if installed["done"] else timer_initial
                    return SimpleNamespace(
                        returncode=0 if state == "active" else 3,
                        stdout=f"{state}\n",
                        stderr="",
                    )
                state = mount_states.get(unit, "inactive")
                return SimpleNamespace(
                    returncode=0 if state == "active" else 3,
                    stdout=f"{state}\n",
                    stderr="",
                )
            if cmd[:3] == ["systemctl", "--user", "is-enabled"]:
                unit = cmd[3]
                if unit == "zotero-sync-watch.service":
                    state = watcher_post_install if installed["done"] else watcher_initial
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
            if cmd in ("gio", "secret-tool"):
                return None
            if cmd == "rclone":
                return "/usr/bin/rclone" if has_rclone else None
            if cmd == "zotero":
                return "/usr/bin/zotero" if has_zotero else None
            if cmd in ("python3", "pdftotext"):
                return f"/usr/bin/{cmd}"
            return None

        fake_zot_instance = MagicMock()
        if zotero_key_info_side_effect is not None:
            fake_zot_instance.key_info.side_effect = zotero_key_info_side_effect
        else:
            fake_zot_instance.key_info.return_value = {"key": api_key}

        buf = io.StringIO()
        fake_tty = io.StringIO()
        fake_tty.isatty = lambda: is_tty  # type: ignore[method-assign]

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("ZOTERO_", "ZSW_"))
        }
        if env_overrides:
            clean_env.update(env_overrides)

        getpass_kwargs = (
            {"side_effect": list(api_keys)} if api_keys is not None else {"return_value": api_key}
        )
        input_kwargs = (
            {"side_effect": inputs}
            if callable(inputs) or isinstance(inputs, (list, tuple, BaseException))
            else {"side_effect": list(inputs)}
        )

        old_cwd = os.getcwd()
        try:
            os.chdir(fake_cwd)
            with (
                patch.dict(os.environ, clean_env, clear=True),
                patch.object(Path, "home", return_value=fake_home),
                patch.object(zsync, "PROJECT_ENV_FILE", fake_cwd / ".env"),
                patch.object(zsync.sys, "stdin", fake_tty),
                patch.object(zsync.shutil, "which", side_effect=fake_which),
                patch.object(zsync.subprocess, "run", side_effect=fake_subprocess_run),
                patch.object(importlib, "import_module", side_effect=fake_import_module),
                patch("builtins.input", **input_kwargs) as mock_input,
                patch.object(zsync.getpass, "getpass", **getpass_kwargs) as mock_getpass,
                patch("pyzotero.zotero.Zotero", return_value=fake_zot_instance) as mock_zotero_cls,
                patch.object(zsync, "stage_desktop_recognizer_assets"),
                contextlib.redirect_stdout(buf),
            ):
                if via_main:
                    argv = ["bootstrap", "--reconfigure"] if reconfigure else ["bootstrap"]
                    rc = zsync.main(argv)
                else:
                    rc = zsync.run_bootstrap(reconfigure=reconfigure)
                self._last_rc = rc
                self._last_autostart_installed = installed["done"]
                self._last_getpass_mock = mock_getpass
                self._last_input_mock = mock_input
                self._last_zotero_cls_mock = mock_zotero_cls
                self._last_zotero_instance = fake_zot_instance
        finally:
            os.chdir(old_cwd)
        return buf.getvalue()

    def test_bootstrap_clean_env_no_rclone_succeeds_and_writes_0600_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "local_pdfs"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="super-secret-api-key",
                has_rclone=False,
                timer_post_install="active",
                watcher_post_install="enabled",
            )

            self.assertEqual(self._last_rc, 0)
            self._last_getpass_mock.assert_called_once()
            self.assertNotIn("super-secret-api-key", output)
            self.assertIn("All configured!", output)
            self.assertIn("rclone: not installed", output)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            self.assertTrue(env_file.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
            self.assertFalse((fake_cwd / ".env").exists())

            env_text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=5551234", env_text)
            self.assertIn("ZOTERO_API_KEY=super-secret-api-key", env_text)
            self.assertIn(f'ZOTERO_SYNC_TARGET_FOLDER="{sync_dir}"', env_text)
            self.assertIn("ZOTERO_MOUNT_UNIT=\n", env_text)

            systemd_dir = fake_home / ".config" / "systemd" / "user"
            sync_service_text = (systemd_dir / "zotero-sync.service").read_text(encoding="utf-8")
            self.assertIn("After=network-online.target\n", sync_service_text)
            self.assertIn("Wants=network-online.target\n", sync_service_text)
            self.assertTrue((fake_home / ".local" / "bin" / "run_zotero_sync.sh").is_file())
            self.assertTrue((systemd_dir / "zotero-sync.timer").is_file())
            self.assertTrue((systemd_dir / "zotero-sync-watch.service").is_file())
            self.assertFalse((systemd_dir / "webdav-koofr.service").exists())

    def test_bootstrap_idempotent_when_run_twice_preserves_env_and_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            # First run
            self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="stable-secret-key",
                timer_post_install="active",
                watcher_post_install="enabled",
            )
            self.assertEqual(self._last_rc, 0)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            with env_file.open("a", encoding="utf-8") as fh:
                fh.write("CUSTOM_USER_SETTING=preserved\n")
            env_snapshot = env_file.read_text(encoding="utf-8")
            sync_service_path = fake_home / ".config" / "systemd" / "user" / "zotero-sync.service"
            unit_snapshot = sync_service_path.read_text(encoding="utf-8")

            # Second run with services already active/enabled: no prompts, no mutations
            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() must not be called on idempotent second run"),
                api_key="stable-secret-key",
                timer_initial="active",
                watcher_initial="enabled",
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn("All configured!", output)
            self.assertFalse(self._last_autostart_installed)
            self.assertEqual(env_file.read_text(encoding="utf-8"), env_snapshot)
            self.assertEqual(sync_service_path.read_text(encoding="utf-8"), unit_snapshot)

    def test_bootstrap_reconfigure_keeps_existing_credentials_and_updates_mount_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="5551234",
                api_key="keep-this-key",
                target_folder=str(sync_dir),
            )
            with env_file.open("a", encoding="utf-8") as fh:
                fh.write("ZOTERO_LOG_RETENTION_DAYS=45\n")

            # Press Enter for library ID, Enter for API key, Enter for target folder, set mount unit
            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["", "", "my-nextcloud.service"],
                api_key="",  # Enter keeps existing API key
                mount_unit_states={"my-nextcloud.service": "active"},
                timer_initial="active",
                watcher_initial="enabled",
                timer_post_install="active",
                watcher_post_install="enabled",
                via_main=True,
                reconfigure=True,
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn("All configured!", output)
            self.assertNotIn("keep-this-key", output)

            env_text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=5551234", env_text)
            self.assertIn("ZOTERO_API_KEY=keep-this-key", env_text)
            self.assertIn("ZOTERO_MOUNT_UNIT=my-nextcloud.service", env_text)
            self.assertIn("ZOTERO_LOG_RETENTION_DAYS=45", env_text)

            sync_service_text = (
                fake_home / ".config" / "systemd" / "user" / "zotero-sync.service"
            ).read_text(encoding="utf-8")
            self.assertIn("After=network-online.target my-nextcloud.service\n", sync_service_text)
            self.assertIn("Wants=network-online.target my-nextcloud.service\n", sync_service_text)

    def test_bootstrap_skips_systemd_gracefully_when_unavailable_and_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "dropbox_zotero"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="secret-key",
                systemd_available=False,
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn("Skipping systemd installation", output)
            self.assertIn("Manual and scheduled execution options", output)
            self.assertIn("All configured!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_summary_fails_when_timer_remains_inactive(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="secret-key",
                timer_post_install="inactive",
                watcher_post_install="enabled",
            )

            self.assertIn("There are pending items above", output)
            self.assertNotIn("All configured!", output)

    def test_bootstrap_summary_fails_when_watcher_remains_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="secret-key",
                timer_post_install="active",
                watcher_post_install="disabled",
            )

            self.assertIn("There are pending items above", output)
            self.assertNotIn("All configured!", output)

    def test_bootstrap_rejects_empty_library_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "sync_folder").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["", ""],
                api_key="secret-key",
            )

            self.assertIn("ZOTERO_LIBRARY_ID is required", output)
            self.assertIn("There are pending items above", output)
            self.assertFalse(
                (fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env").exists()
            )
            self.assertFalse((fake_cwd / ".env").exists())

    def test_no_hardcoded_personal_library_id_in_source(self):
        source = Path(zsync.__file__).read_text(encoding="utf-8")
        self.assertNotIn("10830189", source)

    def test_bootstrap_invalid_credentials_do_not_persist_and_redact_api_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            bad_key = "LEAK_TEST_SECRET_KEY_999"
            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), "", "n"],
                api_key=bad_key,
                zotero_key_info_side_effect=RuntimeError(f"403 Forbidden for key {bad_key}"),
            )

            self.assertEqual(self._last_rc, 1)
            self.assertNotIn(bad_key, output)
            self.assertIn("Credential validation failed", output)
            self.assertIn("There are pending items above", output)
            self.assertFalse(
                (fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env").exists()
            )
            self.assertFalse((fake_cwd / ".env").exists())

    def test_bootstrap_inline_retry_recovers_writes_0600_and_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=[
                    "5551234",      # attempt 1 library id
                    str(sync_dir),  # attempt 1 target folder
                    "",             # attempt 1 optional mount unit
                    "y",            # retry? yes
                    "5559999",      # attempt 2 library id
                    str(sync_dir),  # attempt 2 target folder
                    "",             # attempt 2 optional mount unit
                ],
                api_keys=["bad-secret-key", "good-secret-key"],
                zotero_key_info_side_effect=[
                    RuntimeError("403 Unauthorized: bad-secret-key"),
                    {"key": "good-secret-key"},
                ],
            )

            self.assertEqual(self._last_rc, 0)
            self.assertEqual(self._last_getpass_mock.call_count, 2)
            self.assertNotIn("bad-secret-key", output)
            self.assertNotIn("good-secret-key", output)
            self.assertIn("All configured!", output)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            self.assertTrue(env_file.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
            env_text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=5559999", env_text)
            self.assertIn("ZOTERO_API_KEY=good-secret-key", env_text)

    def test_bootstrap_repairs_broken_existing_config_inline_on_tty(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="111111",
                api_key="old-broken-key",
                target_folder=str(sync_dir),
                library_type="user",
            )

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=[
                    "y",       # repair existing broken config? yes
                    "222222",  # new library id
                    "",        # keep existing target folder
                    "",        # keep existing mount unit (none)
                ],
                api_key="repaired-valid-key",
                zotero_key_info_side_effect=[
                    RuntimeError("403 Invalid key old-broken-key"),
                    {"key": "repaired-valid-key"},
                ],
            )

            self.assertEqual(self._last_rc, 0)
            self.assertNotIn("old-broken-key", output)
            self.assertNotIn("repaired-valid-key", output)
            self.assertIn("All configured!", output)
            env_text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=222222", env_text)
            self.assertIn("ZOTERO_API_KEY=repaired-valid-key", env_text)
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)

    def test_bootstrap_keeps_existing_config_untouched_when_repair_declined_or_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="111111",
                api_key="original-broken-key",
                target_folder=str(sync_dir),
            )
            original_content = env_file.read_text(encoding="utf-8")

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["n"],
                zotero_key_info_side_effect=RuntimeError("403 Invalid key"),
            )

            self.assertEqual(self._last_rc, 1)
            self.assertEqual(env_file.read_text(encoding="utf-8"), original_content)
            self.assertIn(str(env_file), output)
            self.assertIn("There are pending items above", output)

    def test_bootstrap_non_interactive_broken_config_does_not_prompt_and_returns_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="111111",
                api_key="broken-key",
                target_folder=str(sync_dir),
            )

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() must not be called in non-interactive mode"),
                is_tty=False,
                zotero_key_info_side_effect=RuntimeError("403 Forbidden"),
            )

            self.assertEqual(self._last_rc, 1)
            self._last_input_mock.assert_not_called()
            self.assertIn(str(env_file), output)
            self.assertIn("There are pending items above", output)

    def test_bootstrap_uses_group_library_type_and_custom_target_folder_from_project_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            custom_sync_dir = fake_cwd / "custom_sync_folder"
            fake_home.mkdir(parents=True)
            custom_sync_dir.mkdir(parents=True)

            local_env = fake_cwd / ".env"
            local_env.write_text(
                "ZOTERO_LIBRARY_ID=777888\n"
                "ZOTERO_LIBRARY_TYPE=group\n"
                "ZOTERO_API_KEY=group-secret-key\n"
                f'ZOTERO_SYNC_TARGET_FOLDER="{custom_sync_dir}"\n',
                encoding="utf-8",
            )

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() should not be called when project .env is complete"),
                api_key="group-secret-key",
            )

            self.assertEqual(self._last_rc, 0)
            self._last_input_mock.assert_not_called()
            self._last_zotero_cls_mock.assert_called_once_with(
                "777888", "group", "group-secret-key"
            )
            self.assertIn(f"✔ Target folder: {custom_sync_dir}", output)
            self.assertIn("All configured!", output)

            config_env = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            self.assertTrue(config_env.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(config_env).st_mode), 0o600)
            config_text = config_env.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=777888", config_text)
            self.assertIn("ZOTERO_LIBRARY_TYPE=group", config_text)
            self.assertIn(f'ZOTERO_SYNC_TARGET_FOLDER="{custom_sync_dir}"', config_text)

    def test_setup_autostart_directly_loads_project_local_env_without_prompting(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            custom_dir = fake_cwd / "my_zotero_drive"
            fake_home.mkdir(parents=True)
            custom_dir.mkdir(parents=True)

            (fake_cwd / ".env").write_text(
                "ZOTERO_LIBRARY_ID=333444\n"
                "ZOTERO_LIBRARY_TYPE=group\n"
                "ZOTERO_API_KEY=local-env-secret\n"
                f'ZOTERO_SYNC_TARGET_FOLDER="{custom_dir}"\n',
                encoding="utf-8",
            )

            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("ZOTERO_", "ZSW_"))
            }
            old_cwd = os.getcwd()
            try:
                os.chdir(fake_cwd)
                with (
                    patch.dict(os.environ, clean_env, clear=True),
                    patch("builtins.input", side_effect=AssertionError("must not prompt")) as mock_in,
                    patch.object(
                        zsync.getpass,
                        "getpass",
                        side_effect=AssertionError("must not prompt secret"),
                    ) as mock_gp,
                    patch.object(zsync, "stage_desktop_recognizer_assets"),
                    patch.object(
                        zsync.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=0),
                    ),
                ):
                    rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)
            finally:
                os.chdir(old_cwd)

            self.assertEqual(rc, 0)
            mock_in.assert_not_called()
            mock_gp.assert_not_called()

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            self.assertTrue(env_file.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
            text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=333444", text)
            self.assertIn("ZOTERO_LIBRARY_TYPE=group", text)
            self.assertIn("ZOTERO_API_KEY=local-env-secret", text)
            self.assertIn(f'ZOTERO_SYNC_TARGET_FOLDER="{custom_dir}"', text)

    def test_main_bootstrap_propagates_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="valid-key",
                timer_post_install="active",
                watcher_post_install="enabled",
                via_main=True,
            )
            self.assertEqual(self._last_rc, 0)

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="valid-key",
                timer_post_install="inactive",
                watcher_post_install="enabled",
                via_main=True,
            )
            self.assertEqual(self._last_rc, 1)

    def test_bootstrap_aborts_cleanly_on_keyboard_interrupt_and_returns_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), "", KeyboardInterrupt()],
                api_key="interrupted-secret-key",
                zotero_key_info_side_effect=RuntimeError("403 Unauthorized"),
            )

            self.assertEqual(self._last_rc, 1)
            self.assertNotIn("interrupted-secret-key", output)
            self.assertIn("Input interrupted", output)
            self.assertFalse(
                (fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env").exists()
            )

    def test_setup_autostart_respects_zotero_env_file_precedence_over_project_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            explicit_dir = fake_cwd / "explicit_drive"
            project_dir = fake_cwd / "project_drive"
            fake_home.mkdir(parents=True)
            explicit_dir.mkdir(parents=True)
            project_dir.mkdir(parents=True)

            (fake_cwd / ".env").write_text(
                "ZOTERO_LIBRARY_ID=111111\n"
                "ZOTERO_LIBRARY_TYPE=user\n"
                "ZOTERO_API_KEY=project-key\n"
                f'ZOTERO_SYNC_TARGET_FOLDER="{project_dir}"\n',
                encoding="utf-8",
            )
            explicit_env = fake_cwd / "custom.env"
            explicit_env.write_text(
                "ZOTERO_LIBRARY_ID=999999\n"
                "ZOTERO_LIBRARY_TYPE=group\n"
                "ZOTERO_API_KEY=explicit-key\n"
                f'ZOTERO_SYNC_TARGET_FOLDER="{explicit_dir}"\n',
                encoding="utf-8",
            )

            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("ZOTERO_", "ZSW_"))
            }
            clean_env["ZOTERO_ENV_FILE"] = str(explicit_env)

            old_cwd = os.getcwd()
            try:
                os.chdir(fake_cwd)
                with (
                    patch.dict(os.environ, clean_env, clear=True),
                    patch("builtins.input", side_effect=AssertionError("must not prompt")),
                    patch.object(
                        zsync.getpass,
                        "getpass",
                        side_effect=AssertionError("must not prompt secret"),
                    ),
                    patch.object(zsync, "stage_desktop_recognizer_assets"),
                    patch.object(
                        zsync.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=0),
                    ),
                ):
                    rc = zsync.run_setup_autostart_mode([], home_dir=fake_home)
            finally:
                os.chdir(old_cwd)

            self.assertEqual(rc, 0)
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=999999", text)
            self.assertIn("ZOTERO_LIBRARY_TYPE=group", text)
            self.assertIn("ZOTERO_API_KEY=explicit-key", text)
            self.assertIn(f'ZOTERO_SYNC_TARGET_FOLDER="{explicit_dir}"', text)

    def test_bootstrap_runs_stdlib_only_without_pyzotero_or_tqdm(self):
        script_path = Path(zsync.__file__).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir(parents=True)
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("ZOTERO_", "ZSW_", "PYTHONPATH"))
            }
            clean_env["HOME"] = str(fake_home)

            proc = subprocess.run(
                [sys.executable, "-S", str(script_path), "bootstrap"],
                cwd=tmp,
                env=clean_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("ModuleNotFoundError", proc.stderr)
            self.assertNotIn("ModuleNotFoundError", proc.stdout)
            self.assertIn("1/6  System dependencies", proc.stdout)
            self.assertIn("2/6  Python dependencies", proc.stdout)
            self.assertIn("✗ pyzotero: NOT INSTALLED", proc.stdout)
            self.assertIn("✗ python-dotenv: NOT INSTALLED", proc.stdout)
            self.assertIn("✗ tqdm: NOT INSTALLED", proc.stdout)
            self.assertIn("pip install pyzotero python-dotenv tqdm", proc.stdout)
            self.assertIn("5/6  Zotero API connection", proc.stdout)
            self.assertIn("Skipping (missing dependencies or configuration)", proc.stdout)
            self.assertIn("There are pending items above", proc.stdout)
            self.assertNotIn("All configured!", proc.stdout)

    def test_bootstrap_reports_missing_tqdm_and_exits_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="secret-key",
                missing_py_modules={"tqdm"},
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("✗ tqdm: NOT INSTALLED", output)
            self.assertIn("pip install tqdm", output)
            self.assertIn("There are pending items above", output)
            self.assertNotIn("All configured!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_fails_when_configured_mount_unit_is_inactive(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), "custom-cloud.service"],
                api_key="secret-key",
                mount_unit_states={"custom-cloud.service": "inactive"},
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("✗ custom-cloud.service: not found or inactive", output)
            self.assertIn("There are pending items above", output)
            self.assertNotIn("All configured!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_fails_when_target_folder_is_missing_and_skips_autostart(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            fake_home.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)
            missing_dir = fake_home / "missing_sync_folder"

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(missing_dir), ""],
                api_key="secret-key",
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("✗ Target folder not found:", output)
            self.assertIn("ExecStartPre", output)
            self.assertIn("There are pending items above", output)
            self.assertNotIn("All configured!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_fails_when_target_folder_is_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            real_access = os.access

            def fake_access(path, mode):
                if Path(path) == sync_dir and mode == os.R_OK:
                    return False
                return real_access(path, mode)

            with patch.object(zsync.os, "access", side_effect=fake_access):
                output = self._run_bootstrap_isolated(
                    fake_home=fake_home,
                    fake_cwd=fake_cwd,
                    inputs=["5551234", str(sync_dir), ""],
                    api_key="secret-key",
                )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("Target folder is not readable", output)
            self.assertIn("There are pending items above", output)
            self.assertNotIn("All configured!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_rechecks_custom_target_folder_entered_in_step4_and_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            custom_dir = fake_home / "custom_zotero_drive"
            custom_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(custom_dir), ""],
                api_key="secret-key",
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn(f"✔ Target folder: {custom_dir}", output)
            self.assertIn("All configured!", output)
            self.assertTrue(self._last_autostart_installed)

    def test_bootstrap_rechecks_missing_custom_target_folder_entered_in_step4_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            fake_home.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)
            missing_custom = fake_home / "missing_custom_drive"

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(missing_custom), ""],
                api_key="secret-key",
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn(f"✗ Target folder not found: {missing_custom}", output)
            self.assertIn("There are pending items above", output)
            self.assertNotIn("All configured!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_missing_pyzotero_at_runtime_prints_actionable_error_without_traceback(self):
        script_path = Path(zsync.__file__).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir(parents=True)
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("ZOTERO_", "ZSW_", "PYTHONPATH"))
            }
            clean_env.update(
                {
                    "HOME": str(fake_home),
                    "ZOTERO_LIBRARY_ID": "12345",
                    "ZOTERO_API_KEY": "dummy-key",
                    "ZOTERO_SYNC_TARGET_FOLDER": str(fake_home),
                }
            )

            proc = subprocess.run(
                [sys.executable, "-S", str(script_path), "diagnostico"],
                cwd=tmp,
                env=clean_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(proc.returncode, 1)
            self.assertIn("pyzotero", proc.stderr)
            self.assertIn("pip install -r requirements.txt", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_bootstrap_does_not_overwrite_existing_rclone_unit_or_env_on_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="5551234",
                api_key="existing-secret-key",
                target_folder=str(drive_dir),
            )
            original_env = env_file.read_text(encoding="utf-8")

            service_file = (
                fake_home / ".config" / "systemd" / "user" / "rclone-google-drive.service"
            )
            service_file.parent.mkdir(parents=True, exist_ok=True)
            custom_unit = "[Unit]\nDescription=Custom Existing Rclone Unit\n"
            service_file.write_text(custom_unit, encoding="utf-8")

            self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() must not be called when existing files are preserved"),
                api_key="existing-secret-key",
                rclone_state="inactive",
            )

            self._last_input_mock.assert_not_called()
            self.assertEqual(service_file.read_text(encoding="utf-8"), custom_unit)
            self.assertEqual(env_file.read_text(encoding="utf-8"), original_env)

    def test_bootstrap_reports_plugin_ping_active_and_guidance_when_unreachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            with patch.object(
                zsync,
                "request_local_json",
                return_value=(200, {"plugin": "zotero-sync-recognizer"}),
            ):
                output_ok = self._run_bootstrap_isolated(
                    fake_home=fake_home,
                    fake_cwd=fake_cwd,
                    inputs=["5551234", str(drive_dir), ""],
                    api_key="secret-key",
                    rclone_state="active",
                )
            self.assertEqual(self._last_rc, 0)
            self.assertIn("active and authenticated (HTTP 200)", output_ok)

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            with patch.object(
                zsync,
                "request_local_json",
                return_value=(None, {"error": "Connection refused"}),
            ):
                output_missing = self._run_bootstrap_isolated(
                    fake_home=fake_home,
                    fake_cwd=fake_cwd,
                    inputs=["5551234", str(drive_dir), ""],
                    api_key="secret-key",
                    rclone_state="active",
                )
            self.assertEqual(self._last_rc, 0)
            self.assertIn("zotero-sync-recognizer.xpi", output_missing)
            self.assertIn("plugin-ping", output_missing)

    def test_bootstrap_succeeds_with_zotero_desktop_binary_when_zotero_off_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            custom_bin = fake_home / "opt" / "zotero" / "zotero"
            custom_bin.parent.mkdir(parents=True)
            custom_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            custom_bin.chmod(0o755)

            # Configured via zotero_sync.env using a tilde path
            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="5551234",
                api_key="secret-key",
                target_folder=str(sync_dir),
            )
            with env_file.open("a", encoding="utf-8") as fh:
                fh.write("ZOTERO_DESKTOP_BINARY=~/opt/zotero/zotero\n")

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() must not be called"),
                api_key="secret-key",
                has_zotero=False,
                timer_initial="active",
                watcher_initial="enabled",
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn(f"✔ zotero: {custom_bin}", output)
            self.assertIn("All configured!", output)

    def test_bootstrap_succeeds_with_local_bin_zotero_when_zotero_off_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            local_bin = fake_home / ".local" / "bin" / "zotero"
            local_bin.parent.mkdir(parents=True)
            local_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            local_bin.chmod(0o755)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(sync_dir), ""],
                api_key="secret-key",
                has_zotero=False,
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn(f"✔ zotero: {local_bin}", output)
            self.assertIn("All configured!", output)

    def test_bootstrap_blank_zotero_desktop_binary_falls_back_to_local_bin(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            local_bin = fake_home / ".local" / "bin" / "zotero"
            local_bin.parent.mkdir(parents=True)
            local_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            local_bin.chmod(0o755)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="5551234",
                api_key="secret-key",
                target_folder=str(sync_dir),
            )
            with env_file.open("a", encoding="utf-8") as fh:
                fh.write("ZOTERO_DESKTOP_BINARY=   \n")

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() must not be called"),
                api_key="secret-key",
                has_zotero=False,
                timer_initial="active",
                watcher_initial="enabled",
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn(f"✔ zotero: {local_bin}", output)
            self.assertIn("All configured!", output)

    def test_bootstrap_fails_on_invalid_zotero_desktop_binary_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            missing_path = fake_home / "does_not_exist" / "zotero"
            dir_path = fake_home / "zotero_dir"
            dir_path.mkdir(parents=True)
            non_exec_file = fake_home / "zotero_non_exec"
            non_exec_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec_file.chmod(0o644)

            cases = [
                ("missing", str(missing_path), "NOT FOUND"),
                ("directory", str(dir_path), "is a directory"),
                ("non-executable", str(non_exec_file), "NOT EXECUTABLE"),
            ]
            for label, bad_path, expected_msg in cases:
                with self.subTest(case=label):
                    output = self._run_bootstrap_isolated(
                        fake_home=fake_home,
                        fake_cwd=fake_cwd,
                        inputs=["5551234", str(sync_dir), ""],
                        api_key="secret-key",
                        has_zotero=False,
                        env_overrides={"ZOTERO_DESKTOP_BINARY": bad_path},
                    )
                    self.assertEqual(self._last_rc, 1)
                    self.assertIn(bad_path, output)
                    self.assertIn(expected_msg, output)
                    self.assertIn("There are pending items above", output)
                    self.assertNotIn("All configured!", output)

    def test_bootstrap_zotero_binary_errors_localize_in_pt_br(self):
        self.addCleanup(i18n.set_lang, None)
        i18n.set_lang("pt-BR")
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            sync_dir = fake_home / "sync_folder"
            sync_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            missing_path = fake_home / "does_not_exist" / "zotero"
            dir_path = fake_home / "zotero_dir"
            dir_path.mkdir(parents=True)
            non_exec_file = fake_home / "zotero_non_exec"
            non_exec_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec_file.chmod(0o644)

            cases = [
                ("missing", str(missing_path), f"NÃO ENCONTRADO ({missing_path})"),
                ("directory", str(dir_path), f"INVÁLIDO ({dir_path} é um diretório)"),
                ("non-executable", str(non_exec_file), f"NÃO EXECUTÁVEL ({non_exec_file})"),
                ("unset_missing", "", "NÃO ENCONTRADO —"),
            ]
            for label, bad_path, expected_msg in cases:
                with self.subTest(case=label):
                    overrides = {"ZOTERO_DESKTOP_BINARY": bad_path} if bad_path else {}
                    output = self._run_bootstrap_isolated(
                        fake_home=fake_home,
                        fake_cwd=fake_cwd,
                        inputs=["5551234", str(sync_dir), ""],
                        api_key="secret-key",
                        has_zotero=False,
                        env_overrides=overrides,
                    )
                    self.assertEqual(self._last_rc, 1)
                    self.assertIn(expected_msg, output)
                    self.assertNotIn("NOT FOUND", output)
                    self.assertNotIn("NOT EXECUTABLE", output)
                    self.assertNotIn("is a directory", output)

    def test_check_systemd_user_available_localizes_fallbacks_and_preserves_stderr(self):
        self.addCleanup(i18n.set_lang, None)

        for lang, expected_platform, expected_missing, expected_unavail, expected_exited in [
            (
                "en",
                "systemd --user is not available on darwin",
                "systemctl command not found",
                "systemd --user session is unavailable",
                "systemctl --user exited with code 7",
            ),
            (
                "pt-BR",
                "systemd --user não está disponível em darwin",
                "comando systemctl não encontrado",
                "sessão systemd --user indisponível",
                "systemctl --user encerrou com código 7",
            ),
        ]:
            with self.subTest(lang=lang):
                i18n.set_lang(lang)
                with patch.object(zsync.sys, "platform", "darwin"):
                    self.assertEqual(zsync._check_systemd_user_available(), (False, expected_platform))

                with (
                    patch.object(zsync.sys, "platform", "linux"),
                    patch.object(zsync.subprocess, "run", side_effect=FileNotFoundError),
                ):
                    self.assertEqual(zsync._check_systemd_user_available(), (False, expected_missing))

                with (
                    patch.object(zsync.sys, "platform", "linux"),
                    patch.object(
                        zsync.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=1, stderr=""),
                    ),
                    patch.object(zsync, "_is_systemd_unavailable_stderr", return_value=True),
                ):
                    self.assertEqual(zsync._check_systemd_user_available(), (False, expected_unavail))

                with (
                    patch.object(zsync.sys, "platform", "linux"),
                    patch.object(
                        zsync.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=7, stderr=""),
                    ),
                ):
                    self.assertEqual(zsync._check_systemd_user_available(), (False, expected_exited))

                raw_err = "Failed to connect to bus: No medium found"
                with (
                    patch.object(zsync.sys, "platform", "linux"),
                    patch.object(
                        zsync.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=1, stderr=raw_err),
                    ),
                ):
                    self.assertEqual(zsync._check_systemd_user_available(), (False, raw_err))

    def test_bootstrap_mount_prompt_localizes_default_and_clears_on_nenhum_none_or_dash(self):
        self.addCleanup(i18n.set_lang, None)
        i18n.set_lang("pt-BR")

        for clear_token in ("nenhum", "NENHUM", "none", "-"):
            with self.subTest(token=clear_token), tempfile.TemporaryDirectory() as tmp:
                env_file = Path(tmp) / "zotero_sync.env"
                sync_dir = Path(tmp) / "sync_dir"
                sync_dir.mkdir()
                prompts_seen: list[str] = []
                answers = iter(["123456", str(sync_dir), clear_token])

                def fake_input(prompt=""):
                    prompts_seen.append(prompt)
                    return next(answers)

                with (
                    patch.object(zsync, "_is_interactive_stdin", return_value=True),
                    patch("builtins.input", side_effect=fake_input),
                    patch.object(zsync, "_prompt_secret", return_value="dummy-zotero-key"),
                    patch.object(zsync, "_validate_zotero_credentials", return_value=(True, "")),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    saved_ok, validated_ok, values = zsync._prompt_and_validate_bootstrap_credentials(
                        env_file=env_file,
                        default_target_folder="",
                        default_library_type="user",
                        existing_values={"ZOTERO_MOUNT_UNIT": "my-drive.service"},
                        can_validate_api=True,
                    )

                self.assertTrue(saved_ok)
                self.assertTrue(validated_ok)
                self.assertEqual(values["ZOTERO_MOUNT_UNIT"], "")

        # Verify default display uses localized '[nenhum]' when no mount unit is set
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "zotero_sync.env"
            sync_dir = Path(tmp) / "sync_dir"
            sync_dir.mkdir()
            prompts_seen = []
            answers = iter(["123456", str(sync_dir), ""])

            def fake_input_default(prompt=""):
                prompts_seen.append(prompt)
                return next(answers)

            with (
                patch.object(zsync, "_is_interactive_stdin", return_value=True),
                patch("builtins.input", side_effect=fake_input_default),
                patch.object(zsync, "_prompt_secret", return_value="dummy-zotero-key"),
                patch.object(zsync, "_validate_zotero_credentials", return_value=(True, "")),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                zsync._prompt_and_validate_bootstrap_credentials(
                    env_file=env_file,
                    default_target_folder="",
                    default_library_type="user",
                    existing_values={},
                    can_validate_api=True,
                )

            self.assertTrue(any("[nenhum]" in p for p in prompts_seen), prompts_seen)
            self.assertFalse(any("[none]" in p for p in prompts_seen), prompts_seen)

    def test_bootstrap_step6_unset_target_localizes_in_pt_br(self):
        self.addCleanup(i18n.set_lang, None)
        i18n.set_lang("pt-BR")
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            fake_home.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)
            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=[],
                is_tty=False,
                timer_initial="inactive",
                watcher_initial="disabled",
            )
            self.assertEqual(self._last_rc, 1)
            self.assertIn("Pasta de destino indisponível (não definida)", output)
            self.assertNotIn("(unset)", output)


if __name__ == "__main__":
    unittest.main()
