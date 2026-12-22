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

import zotero_sync_webdav as zsync


class BootstrapTests(unittest.TestCase):
    """Verify run_bootstrap credential protection, unit installation, and post-install summary."""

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
        rclone_state: str = "active",
        missing_py_modules: set[str] | None = None,
        zotero_key_info_side_effect=None,
        is_tty: bool = True,
        env_overrides: dict[str, str] | None = None,
        via_main: bool = False,
    ) -> str:
        installed = {"done": False}
        missing_mods = set(missing_py_modules or ())
        real_import_module = importlib.import_module

        def fake_import_module(name, package=None):
            if name in missing_mods:
                raise ModuleNotFoundError(f"No module named {name!r}", name=name)
            return real_import_module(name, package=package)

        def fake_subprocess_run(cmd, *args, **kwargs):
            if cmd[:3] == ["systemctl", "--user", "is-active"]:
                unit = cmd[3]
                if unit == "rclone-google-drive.service":
                    return SimpleNamespace(
                        returncode=0 if rclone_state == "active" else 3,
                        stdout=f"{rclone_state}\n",
                        stderr="",
                    )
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
                rc = zsync.main(["bootstrap"]) if via_main else zsync.run_bootstrap()
                self._last_rc = rc
                self._last_autostart_installed = installed["done"]
                self._last_getpass_mock = mock_getpass
                self._last_input_mock = mock_input
                self._last_zotero_cls_mock = mock_zotero_cls
                self._last_zotero_instance = fake_zot_instance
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

    def test_bootstrap_invalid_credentials_do_not_persist_and_redact_api_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            bad_key = "LEAK_TEST_SECRET_KEY_999"
            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", "", "n"],
                api_key=bad_key,
                zotero_key_info_side_effect=RuntimeError(f"403 Forbidden for key {bad_key}"),
            )

            self.assertEqual(self._last_rc, 1)
            self.assertNotIn(bad_key, output)
            self.assertIn("Falha na validação das credenciais", output)
            self.assertIn("Há itens pendentes acima", output)
            self.assertFalse(
                (fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env").exists()
            )
            self.assertFalse((fake_cwd / ".env").exists())

    def test_bootstrap_inline_retry_recovers_writes_0600_and_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=[
                    "5551234",  # attempt 1 library id
                    "",         # attempt 1 target folder
                    "s",        # retry? yes
                    "5559999",  # attempt 2 library id
                    "",         # attempt 2 target folder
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
            self.assertIn("Tudo configurado!", output)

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
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="111111",
                api_key="old-broken-key",
                target_folder=str(drive_dir),
                library_type="user",
            )

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=[
                    "s",        # repair existing broken config? yes
                    "222222",   # new library id
                    "",         # keep default target folder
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
            self.assertIn("Tudo configurado!", output)
            env_text = env_file.read_text(encoding="utf-8")
            self.assertIn("ZOTERO_LIBRARY_ID=222222", env_text)
            self.assertIn("ZOTERO_API_KEY=repaired-valid-key", env_text)
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)

    def test_bootstrap_keeps_existing_config_untouched_when_repair_declined_or_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="111111",
                api_key="original-broken-key",
                target_folder=str(drive_dir),
            )
            original_content = env_file.read_text(encoding="utf-8")

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["n"],  # decline repair
                zotero_key_info_side_effect=RuntimeError("403 Invalid key"),
            )

            self.assertEqual(self._last_rc, 1)
            self.assertEqual(env_file.read_text(encoding="utf-8"), original_content)
            self.assertIn(str(env_file), output)
            self.assertIn("Há itens pendentes acima", output)

    def test_bootstrap_non_interactive_broken_config_does_not_prompt_and_returns_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            env_file = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            zsync.write_zotero_env_file(
                env_file=env_file,
                library_id="111111",
                api_key="broken-key",
                target_folder=str(drive_dir),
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
            self.assertIn("Há itens pendentes acima", output)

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
            self.assertIn(f"✔ Pasta do drive: {custom_sync_dir}", output)
            self.assertIn("Tudo configurado!", output)

            # Step 6 handoff via setup-autostart should have written zotero_sync.env preserving group type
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
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", ""],
                api_key="valid-key",
                timer_post_install="active",
                watcher_post_install="enabled",
                via_main=True,
            )
            self.assertEqual(self._last_rc, 0)

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", ""],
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
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", "", KeyboardInterrupt()],
                api_key="interrupted-secret-key",
                zotero_key_info_side_effect=RuntimeError("403 Unauthorized"),
            )

            self.assertEqual(self._last_rc, 1)
            self.assertNotIn("interrupted-secret-key", output)
            self.assertIn("Entrada interrompida", output)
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
            self.assertIn("1/6  Dependências do sistema", proc.stdout)
            self.assertIn("2/6  Dependências Python", proc.stdout)
            self.assertIn("✗ pyzotero: NÃO INSTALADO", proc.stdout)
            self.assertIn("✗ python-dotenv: NÃO INSTALADO", proc.stdout)
            self.assertIn("✗ tqdm: NÃO INSTALADO", proc.stdout)
            self.assertIn("pip install pyzotero python-dotenv tqdm", proc.stdout)
            self.assertIn("5/6  Conexão com Zotero API", proc.stdout)
            self.assertIn("Pulando (dependências ou .env ausentes)", proc.stdout)
            self.assertIn("Há itens pendentes acima", proc.stdout)
            self.assertNotIn("Tudo configurado!", proc.stdout)

    def test_bootstrap_reports_missing_tqdm_and_exits_1(self):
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
                missing_py_modules={"tqdm"},
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("✗ tqdm: NÃO INSTALADO", output)
            self.assertIn("pip install tqdm", output)
            self.assertIn("Há itens pendentes acima", output)
            self.assertNotIn("Tudo configurado!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_fails_when_rclone_service_is_inactive(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["n", "5551234", ""],
                api_key="secret-key",
                rclone_state="inactive",
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("✗ rclone-google-drive.service: não encontrado ou inativo", output)
            self.assertIn("Há itens pendentes acima", output)
            self.assertNotIn("Tudo configurado!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_fails_when_target_folder_is_missing_and_skips_autostart(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            fake_home.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", ""],
                api_key="secret-key",
                rclone_state="active",
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("✗ Pasta do drive não encontrada:", output)
            self.assertIn("ExecStartPre", output)
            self.assertIn("Há itens pendentes acima", output)
            self.assertNotIn("Tudo configurado!", output)
            self.assertFalse(self._last_autostart_installed)

    def test_bootstrap_fails_when_target_folder_is_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            drive_dir = fake_home / "Google Drive" / "zoterodb"
            drive_dir.mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            real_access = os.access

            def fake_access(path, mode):
                if Path(path) == drive_dir and mode == os.R_OK:
                    return False
                return real_access(path, mode)

            with patch.object(zsync.os, "access", side_effect=fake_access):
                output = self._run_bootstrap_isolated(
                    fake_home=fake_home,
                    fake_cwd=fake_cwd,
                    inputs=["5551234", ""],
                    api_key="secret-key",
                    rclone_state="active",
                )

            self.assertEqual(self._last_rc, 1)
            self.assertIn("sem permissão de leitura", output)
            self.assertIn("Há itens pendentes acima", output)
            self.assertNotIn("Tudo configurado!", output)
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
                inputs=["5551234", str(custom_dir)],
                api_key="secret-key",
                rclone_state="active",
            )

            self.assertEqual(self._last_rc, 0)
            self.assertIn(f"✔ Pasta do drive: {custom_dir}", output)
            self.assertIn("Tudo configurado!", output)
            self.assertTrue(self._last_autostart_installed)

    def test_bootstrap_rechecks_missing_custom_target_folder_entered_in_step4_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)
            missing_custom = fake_home / "missing_custom_drive"

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=["5551234", str(missing_custom)],
                api_key="secret-key",
                rclone_state="active",
            )

            self.assertEqual(self._last_rc, 1)
            self.assertIn(f"✗ Pasta do drive não encontrada: {missing_custom}", output)
            self.assertIn("Há itens pendentes acima", output)
            self.assertNotIn("Tudo configurado!", output)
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

    def test_bootstrap_installs_rclone_unit_from_template_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=[
                    "s",        # install rclone-google-drive.service from template
                    "",         # default remote ("Google Drive:")
                    "",         # default mount path ("%h/Google Drive")
                    "5551234",  # library id
                    "",         # default target folder
                ],
                api_key="secret-key",
                rclone_state="inactive",
            )

            service_file = (
                fake_home / ".config" / "systemd" / "user" / "rclone-google-drive.service"
            )
            self.assertTrue(service_file.is_file())
            unit_text = service_file.read_text(encoding="utf-8")
            self.assertIn('rclone mount "Google Drive:" "%h/Google Drive"', unit_text)
            self.assertIn("Unidade criada a partir do template", output)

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

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() must not be called when existing files are preserved"),
                api_key="existing-secret-key",
                rclone_state="inactive",
            )

            self._last_input_mock.assert_not_called()
            self.assertEqual(service_file.read_text(encoding="utf-8"), custom_unit)
            self.assertEqual(env_file.read_text(encoding="utf-8"), original_env)
            self.assertIn("mantida sem sobrescrever", output)

    def test_bootstrap_non_interactive_reports_template_commands_without_prompting(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            output = self._run_bootstrap_isolated(
                fake_home=fake_home,
                fake_cwd=fake_cwd,
                inputs=AssertionError("input() must not be called in non-interactive mode"),
                is_tty=False,
                rclone_state="inactive",
            )

            self.assertEqual(self._last_rc, 1)
            self._last_input_mock.assert_not_called()
            self.assertIn("rclone-google-drive.service.example", output)
            self.assertIn("systemctl --user enable --now rclone-google-drive.service", output)

    def test_bootstrap_reports_plugin_ping_active_and_guidance_when_unreachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            with patch.object(
                zsync,
                "request_local_json",
                return_value=(200, {"plugin": "zotero-sync-recognizer"}),
            ):
                output_ok = self._run_bootstrap_isolated(
                    fake_home=fake_home,
                    fake_cwd=fake_cwd,
                    inputs=["5551234", ""],
                    api_key="secret-key",
                    rclone_state="active",
                )
            self.assertEqual(self._last_rc, 0)
            self.assertIn("ativo e autenticado (HTTP 200)", output_ok)

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "workdir"
            (fake_home / "Google Drive" / "zoterodb").mkdir(parents=True)
            fake_cwd.mkdir(parents=True)

            with patch.object(
                zsync,
                "request_local_json",
                return_value=(None, {"error": "Connection refused"}),
            ):
                output_missing = self._run_bootstrap_isolated(
                    fake_home=fake_home,
                    fake_cwd=fake_cwd,
                    inputs=["5551234", ""],
                    api_key="secret-key",
                    rclone_state="active",
                )
            self.assertEqual(self._last_rc, 0)
            self.assertIn("zotero-sync-recognizer.xpi", output_missing)
            self.assertIn("plugin-ping", output_missing)


if __name__ == "__main__":
    unittest.main()
