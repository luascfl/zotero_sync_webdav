import io
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import zotero_sync_webdav as zsync


def _extract_write_env_file_function(shell_script: str) -> str:
    match = re.search(
        r"^write_env_file\(\)\s*\{.*?^\}",
        shell_script,
        flags=re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise AssertionError("write_env_file() não encontrada em SETUP_AUTOSTART_SHELL")
    return match.group(0)


class CredentialPermissionsTests(unittest.TestCase):
    """Garante permissões restritas (0700 dir / 0600 arquivo) para credenciais .env."""

    def test_write_secret_env_file_creates_0700_dir_and_0600_file_under_umask_0022(self):
        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                config_dir = Path(tmpdir) / ".config" / "zotero_sync_webdav"
                env_file = config_dir / "zotero_sync.env"
                content = "ZOTERO_API_KEY=SECRET_KEY_123\n"

                zsync.write_secret_env_file(env_file, content, restrict_parent_dir=True)

                dir_mode = stat.S_IMODE(os.stat(config_dir).st_mode)
                file_mode = stat.S_IMODE(os.stat(env_file).st_mode)
                self.assertEqual(dir_mode & 0o077, 0)
                self.assertEqual(dir_mode, 0o700)
                self.assertEqual(file_mode & 0o077, 0)
                self.assertEqual(file_mode, 0o600)
                self.assertEqual(env_file.read_text(encoding="utf-8"), content)
                self.assertEqual([p.name for p in config_dir.iterdir()], ["zotero_sync.env"])
        finally:
            os.umask(old_umask)

    def test_write_secret_env_file_tightens_existing_0755_dir_and_0644_file(self):
        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                config_dir = Path(tmpdir) / "zotero_sync_webdav"
                config_dir.mkdir(mode=0o755)
                os.chmod(config_dir, 0o755)
                env_file = config_dir / "zotero_sync.env"
                env_file.write_text("OLD=1\n", encoding="utf-8")
                os.chmod(env_file, 0o644)

                zsync.write_secret_env_file(
                    env_file,
                    "ZOTERO_API_KEY=NEW_SECRET\n",
                    restrict_parent_dir=True,
                )

                self.assertEqual(stat.S_IMODE(os.stat(config_dir).st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
                self.assertEqual(
                    env_file.read_text(encoding="utf-8"),
                    "ZOTERO_API_KEY=NEW_SECRET\n",
                )
        finally:
            os.umask(old_umask)

    def test_write_secret_env_file_local_env_tightens_file_without_changing_parent_dir(self):
        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                work_dir = Path(tmpdir) / "project"
                work_dir.mkdir(mode=0o755)
                os.chmod(work_dir, 0o755)
                local_env = work_dir / ".env"
                local_env.write_text("OLD=1\n", encoding="utf-8")
                os.chmod(local_env, 0o644)

                zsync.write_secret_env_file(local_env, "ZOTERO_API_KEY=LOCAL_KEY\n")

                self.assertEqual(stat.S_IMODE(os.stat(work_dir).st_mode), 0o755)
                self.assertEqual(stat.S_IMODE(os.stat(local_env).st_mode), 0o600)
                self.assertEqual(
                    local_env.read_text(encoding="utf-8"),
                    "ZOTERO_API_KEY=LOCAL_KEY\n",
                )
        finally:
            os.umask(old_umask)

    def test_prompt_secret_uses_getpass_on_tty_and_input_on_non_tty(self):
        fake_tty = io.StringIO()
        fake_tty.isatty = lambda: True  # type: ignore[method-assign]
        with patch.object(zsync.sys, "stdin", fake_tty), patch.object(
            zsync.getpass, "getpass", return_value="tty_secret"
        ) as mock_getpass:
            self.assertEqual(zsync._prompt_secret("KEY: "), "tty_secret")
            mock_getpass.assert_called_once_with("KEY: ")

        fake_pipe = io.StringIO()
        fake_pipe.isatty = lambda: False  # type: ignore[method-assign]
        with patch.object(zsync.sys, "stdin", fake_pipe), patch(
            "builtins.input", return_value="pipe_secret"
        ) as mock_input:
            self.assertEqual(zsync._prompt_secret("KEY: "), "pipe_secret")
            mock_input.assert_called_once_with("KEY: ")

    def test_run_bootstrap_cli_creates_owner_only_env_files_under_umask_0022(self):
        script_path = Path(zsync.__file__).resolve()
        with tempfile.TemporaryDirectory() as tmpdir:
            run_dir = Path(tmpdir)
            home_dir = run_dir / "home_bootstrap"
            work_dir = run_dir / "work_bootstrap"
            drive_dir = work_dir / "drive"
            home_dir.mkdir()
            drive_dir.mkdir(parents=True)

            env = os.environ.copy()
            env["HOME"] = str(home_dir)
            for key in [k for k in env if k.startswith(("ZOTERO_", "ZSW_"))]:
                env.pop(key)

            stdin_payload = f"123456\nDUMMY_CANARY_KEY_BOOTSTRAP\n{drive_dir}\n"
            proc = subprocess.run(
                [sys.executable, str(script_path), "bootstrap"],
                cwd=str(work_dir),
                env=env,
                input=stdin_payload,
                text=True,
                capture_output=True,
                preexec_fn=lambda: os.umask(0o022),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

            config_dir = home_dir / ".config" / "zotero_sync_webdav"
            cfg_env = config_dir / "zotero_sync.env"
            loc_env = work_dir / ".env"

            self.assertTrue(config_dir.is_dir())
            self.assertTrue(cfg_env.is_file())
            self.assertTrue(loc_env.is_file())

            cfg_dir_mode = stat.S_IMODE(os.stat(config_dir).st_mode)
            cfg_file_mode = stat.S_IMODE(os.stat(cfg_env).st_mode)
            loc_file_mode = stat.S_IMODE(os.stat(loc_env).st_mode)

            self.assertEqual(cfg_dir_mode & 0o077, 0)
            self.assertEqual(cfg_dir_mode, 0o700)
            self.assertEqual(cfg_file_mode & 0o077, 0)
            self.assertEqual(cfg_file_mode, 0o600)
            self.assertEqual(loc_file_mode & 0o077, 0)
            self.assertEqual(loc_file_mode, 0o600)

            self.assertIn("ZOTERO_API_KEY=DUMMY_CANARY_KEY_BOOTSTRAP", cfg_env.read_text(encoding="utf-8"))
            self.assertIn("ZOTERO_API_KEY=DUMMY_CANARY_KEY_BOOTSTRAP", loc_env.read_text(encoding="utf-8"))

    def test_setup_autostart_write_env_file_enforces_0700_and_0600_under_umask_0022(self):
        write_env_fn = _extract_write_env_file_function(zsync.SETUP_AUTOSTART_SHELL)
        with tempfile.TemporaryDirectory() as tmpdir:
            config_dir = Path(tmpdir) / ".config" / "zotero_sync_webdav"
            env_file = config_dir / "zotero_sync.env"

            bash_script = f"""
set -euo pipefail
umask 0022
CONFIG_DIR={str(config_dir)!r}
ENV_FILE={str(env_file)!r}
declare -gA ENV_VARS=(
  [ZOTERO_LIBRARY_ID]="12345"
  [ZOTERO_API_KEY]="CANARY_AUTOSTART_SECRET"
)
{write_env_fn}
write_env_file
printf 'CALLER_UMASK=%s\\n' "$(umask)"
"""
            proc = subprocess.run(
                ["bash", "-c", bash_script],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("CALLER_UMASK=0022", proc.stdout)

            self.assertEqual(stat.S_IMODE(os.stat(config_dir).st_mode) & 0o077, 0)
            self.assertEqual(stat.S_IMODE(os.stat(config_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode) & 0o077, 0)
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
            self.assertEqual([p.name for p in config_dir.iterdir()], ["zotero_sync.env"])
            self.assertIn("ZOTERO_API_KEY=CANARY_AUTOSTART_SECRET", env_file.read_text(encoding="utf-8"))

            # Pre-existing broader permissions should be repaired on rewrite.
            os.chmod(config_dir, 0o755)
            os.chmod(env_file, 0o644)
            proc2 = subprocess.run(
                ["bash", "-c", bash_script],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
            self.assertEqual(stat.S_IMODE(os.stat(config_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
