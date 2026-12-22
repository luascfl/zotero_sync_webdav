"""Tests for US-001: import-safety and testability of zotero_sync_webdav."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "zotero_sync_webdav.py"


def _isolated_env(home_dir: str) -> dict[str, str]:
    """Return a clean environment isolated to home_dir with no ZOTERO_* vars."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("ZOTERO_")
    }
    env["HOME"] = home_dir
    env["XDG_CACHE_HOME"] = os.path.join(home_dir, ".cache")
    env["XDG_CONFIG_HOME"] = os.path.join(home_dir, ".config")
    env["ZOTERO_ENV_FILE"] = os.path.join(home_dir, "nonexistent.env")
    return env


def _files_under_cache(home_dir: str) -> list[str]:
    cache_root = Path(home_dir) / ".cache" / "zotero_sync_webdav"
    if not cache_root.exists():
        return []
    return sorted(
        str(p.relative_to(cache_root))
        for p in cache_root.rglob("*")
        if p.is_file()
    )


class ImportSafetyTests(unittest.TestCase):
    """Verify the module can be imported without env vars or side effects."""

    def test_import_without_env_vars(self):
        """Import succeeds even with no ZOTERO env vars set."""
        # The module is already imported by the test harness with a temp env.
        # This confirms it doesn't crash at import.
        import zotero_sync_webdav as zsync
        self.assertTrue(hasattr(zsync, 'normalize_filename'))
        self.assertTrue(hasattr(zsync, 'normalize_aggressive'))
        self.assertTrue(hasattr(zsync, 'resolve_target_folder'))

    def test_normalize_filename_accessible(self):
        import zotero_sync_webdav as zsync
        result = zsync.normalize_filename("Cópia de Teste.PDF")
        self.assertEqual(result, "cópia de teste.pdf")

    def test_normalize_aggressive_accessible(self):
        import zotero_sync_webdav as zsync
        result = zsync.normalize_aggressive("Formação e rompimento.pdf")
        self.assertEqual(result, "formacao e rompimento.pdf")

    def test_resolve_target_folder_with_existing_dir(self):
        import zotero_sync_webdav as zsync
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(zsync.resolve_target_folder(td), td)

    def test_resolve_target_folder_with_empty(self):
        import zotero_sync_webdav as zsync
        self.assertEqual(zsync.resolve_target_folder(""), "")
        self.assertEqual(zsync.resolve_target_folder(None), "")


class ConfigValidationTests(unittest.TestCase):
    """Verify check_environment_requirements raises for missing config."""

    def test_missing_all_raises(self):
        import zotero_sync_webdav as zsync
        # Save originals
        orig = (zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded)
        try:
            zsync.LIBRARY_ID = ""
            zsync.API_KEY = ""
            zsync.TARGET_FOLDER_RAW = ""
            zsync._config_loaded = True  # prevent re-load from .env
            with self.assertRaises(RuntimeError) as ctx:
                zsync.check_environment_requirements()
            self.assertIn("ZOTERO_LIBRARY_ID", str(ctx.exception))
            self.assertIn("ZOTERO_API_KEY", str(ctx.exception))
        finally:
            zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded = orig

    def test_partial_missing_raises(self):
        import zotero_sync_webdav as zsync
        orig = (zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded)
        try:
            zsync.LIBRARY_ID = "12345"
            zsync.API_KEY = ""
            zsync.TARGET_FOLDER_RAW = "/tmp"
            zsync._config_loaded = True
            with self.assertRaises(RuntimeError) as ctx:
                zsync.check_environment_requirements()
            self.assertIn("ZOTERO_API_KEY", str(ctx.exception))
            self.assertNotIn("ZOTERO_LIBRARY_ID", str(ctx.exception))
        finally:
            zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded = orig

    def test_all_present_passes(self):
        import zotero_sync_webdav as zsync
        orig = (zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded)
        try:
            zsync.LIBRARY_ID = "12345"
            zsync.API_KEY = "secret"
            zsync.TARGET_FOLDER_RAW = "/tmp"
            zsync._config_loaded = True
            # Should not raise
            zsync.check_environment_requirements()
        finally:
            zsync.LIBRARY_ID, zsync.API_KEY, zsync.TARGET_FOLDER_RAW, zsync._config_loaded = orig


class LoadEnvFileTests(unittest.TestCase):
    """Verify load_env_file parses env correctly."""

    def test_load_env_file_basic(self):
        import zotero_sync_webdav as zsync
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env", delete=False) as f:
            f.write("TEST_LOAD_ENV_VAR=hello_world\n")
            f.write("# comment\n")
            f.write("\n")
            f.write('TEST_QUOTED_VAR="quoted_value"\n')
            env_path = f.name
        try:
            os.environ.pop("TEST_LOAD_ENV_VAR", None)
            os.environ.pop("TEST_QUOTED_VAR", None)
            zsync.load_env_file(env_path)
            self.assertEqual(os.environ.get("TEST_LOAD_ENV_VAR"), "hello_world")
            self.assertEqual(os.environ.get("TEST_QUOTED_VAR"), "quoted_value")
        finally:
            os.unlink(env_path)
            os.environ.pop("TEST_LOAD_ENV_VAR", None)
            os.environ.pop("TEST_QUOTED_VAR", None)

    def test_load_env_file_no_override(self):
        import zotero_sync_webdav as zsync
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env", delete=False) as f:
            f.write("TEST_NO_OVERRIDE=from_file\n")
            env_path = f.name
        try:
            os.environ["TEST_NO_OVERRIDE"] = "from_env"
            zsync.load_env_file(env_path, override=False)
            self.assertEqual(os.environ["TEST_NO_OVERRIDE"], "from_env")
        finally:
            os.unlink(env_path)
            os.environ.pop("TEST_NO_OVERRIDE", None)

    def test_load_env_file_missing(self):
        import zotero_sync_webdav as zsync
        # Should not raise
        zsync.load_env_file("/tmp/does-not-exist-xyz.env")

    def test_load_env_file_duplicate_keys(self):
        import zotero_sync_webdav as zsync
        with tempfile.NamedTemporaryFile(mode="w", suffix=".env", delete=False) as f:
            f.write("TEST_DUP_KEY=first\n")
            f.write("TEST_DUP_KEY=second\n")
            env_path = f.name
        try:
            os.environ.pop("TEST_DUP_KEY", None)
            zsync.load_env_file(env_path, override=False)
            self.assertEqual(os.environ.get("TEST_DUP_KEY"), "first")

            os.environ.pop("TEST_DUP_KEY", None)
            zsync.load_env_file(env_path, override=True)
            self.assertEqual(os.environ.get("TEST_DUP_KEY"), "second")

            parsed = zsync._parse_env_file_values(Path(env_path))
            self.assertEqual(parsed.get("TEST_DUP_KEY"), "second")
        finally:
            os.unlink(env_path)
            os.environ.pop("TEST_DUP_KEY", None)


class ImportAndReadOnlyCliSideEffectTests(unittest.TestCase):
    """Verify module import and read-only CLI commands produce zero cache writes and empty stderr."""

    def test_fresh_import_creates_no_files_and_empty_stderr(self):
        with tempfile.TemporaryDirectory() as home_dir:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import zotero_sync_webdav as z; "
                        "assert z.LOG_FILE_PATH is None; "
                        "assert z._HASH_CACHE_LOADED is False; "
                        "assert z._HASH_CACHE_ATEXIT_REGISTERED is False"
                    ),
                ],
                cwd=str(REPO_ROOT),
                env=_isolated_env(home_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertEqual(_files_under_cache(home_dir), [])

    def test_cli_help_creates_no_files_and_empty_stderr(self):
        with tempfile.TemporaryDirectory() as home_dir:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--help"],
                cwd=str(REPO_ROOT),
                env=_isolated_env(home_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertIn("usage:", proc.stdout.lower())
            self.assertEqual(_files_under_cache(home_dir), [])

    def test_cli_explicar_creates_no_files_and_empty_stderr(self):
        with tempfile.TemporaryDirectory() as home_dir:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "explicar", "ZSW-HASH-003"],
                cwd=str(REPO_ROOT),
                env=_isolated_env(home_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertIn("ZSW-HASH-003", proc.stdout)
            self.assertEqual(_files_under_cache(home_dir), [])

    def test_cli_eventos_creates_no_files_and_empty_stderr(self):
        with tempfile.TemporaryDirectory() as home_dir:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "eventos"],
                cwd=str(REPO_ROOT),
                env=_isolated_env(home_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertEqual(_files_under_cache(home_dir), [])

    def test_cli_reparar_titulos_without_credentials_exits_1_without_traceback(self):
        with tempfile.TemporaryDirectory() as home_dir:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "reparar-titulos"],
                cwd=str(REPO_ROOT),
                env=_isolated_env(home_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}")
            self.assertIn("ZOTERO_LIBRARY_ID", proc.stdout)
            self.assertIn("ZOTERO_API_KEY", proc.stdout)
            self.assertNotIn("Traceback", proc.stdout)
            self.assertNotIn("Traceback", proc.stderr)


class RepairTitlesMissingCredentialsUnitTests(unittest.TestCase):
    """Verify run_repair_titles_mode handles RuntimeError from check_environment_requirements."""

    def test_run_repair_titles_mode_catches_runtime_error_and_returns_1(self):
        import zotero_sync_webdav as zsync

        out = io.StringIO()
        with mock.patch.object(zsync, "load_config"), \
                mock.patch.object(
                    zsync,
                    "check_environment_requirements",
                    side_effect=RuntimeError("Defina as variáveis de ambiente obrigatórias (ZOTERO_LIBRARY_ID, ZOTERO_API_KEY)."),
                ), \
                mock.patch.object(
                    zsync,
                    "connect_zotero_client",
                    side_effect=AssertionError("connect_zotero_client must not be called when credentials are missing"),
                ), \
                contextlib.redirect_stdout(out):
            rc = zsync.run_repair_titles_mode(dry_run=True)

        self.assertEqual(rc, 1)
        self.assertIn("ZOTERO_LIBRARY_ID", out.getvalue())
        self.assertIn("ZOTERO_API_KEY", out.getvalue())


class LazyHashCacheAndLoggingRuntimeTests(unittest.TestCase):
    """Verify lazy HASH_CACHE loading, dirty tracking, atomic save, and runtime logging."""

    def test_dirty_tracking_and_atomic_save_only_writes_when_dirty(self):
        import zotero_sync_webdav as zsync

        with tempfile.TemporaryDirectory() as td:
            cache_file = os.path.join(td, "hash_cache.json")
            sample_a = Path(td) / "a.pdf"
            sample_b = Path(td) / "b.pdf"
            sample_dir = Path(td) / "old_dir"
            sample_dir.mkdir()
            sample_in_dir = sample_dir / "doc.pdf"
            sample_a.write_bytes(b"pdf-a")
            sample_b.write_bytes(b"pdf-b")
            sample_in_dir.write_bytes(b"pdf-dir")

            fake_global_cache: dict[str, dict] = {}
            orig_dirty = zsync._HASH_CACHE_DIRTY
            try:
                with mock.patch.object(zsync, "CACHE_DIR", td), \
                        mock.patch.object(zsync, "CACHE_FILE", cache_file), \
                        mock.patch.object(zsync, "HASH_CACHE", fake_global_cache):
                    zsync._HASH_CACHE_DIRTY = False

                    # Clean cache must not write to disk.
                    self.assertFalse(zsync.flush_hash_cache_if_dirty())
                    self.assertFalse(os.path.exists(cache_file))

                    # Mutating a separate local dict must not dirty the global flag.
                    local_cache: dict[str, dict] = {}
                    zsync.set_cached_hash(str(sample_a), "h-local", local_cache, sample_a.stat())
                    self.assertFalse(zsync._HASH_CACHE_DIRTY)

                    # set_cached_hash on global HASH_CACHE marks dirty.
                    zsync.set_cached_hash(str(sample_a), "h-a", zsync.HASH_CACHE, sample_a.stat())
                    self.assertTrue(zsync._HASH_CACHE_DIRTY)

                    # Atomic flush writes cache_file via os.replace and clears dirty flag.
                    real_replace = os.replace
                    replace_calls = []

                    def spy_replace(src, dst):
                        replace_calls.append((src, dst))
                        return real_replace(src, dst)

                    with mock.patch("os.replace", side_effect=spy_replace):
                        self.assertTrue(zsync.flush_hash_cache_if_dirty())
                    self.assertFalse(zsync._HASH_CACHE_DIRTY)
                    self.assertEqual(len(replace_calls), 1)
                    self.assertEqual(replace_calls[0][1], cache_file)
                    self.assertTrue(os.path.exists(cache_file))
                    # No leftover temp files.
                    self.assertEqual([f for f in os.listdir(td) if f.endswith(".tmp")], [])

                    payload = json.loads(Path(cache_file).read_text(encoding="utf-8"))
                    self.assertEqual(payload["version"], zsync.CACHE_VERSION)
                    self.assertIn(os.path.abspath(str(sample_a)), payload["entries"])

                    # rename_cache_entry marks dirty only when entry exists.
                    zsync.rename_cache_entry(zsync.HASH_CACHE, str(sample_b), str(sample_a))
                    self.assertFalse(zsync._HASH_CACHE_DIRTY)
                    zsync.rename_cache_entry(zsync.HASH_CACHE, str(sample_a), str(sample_b))
                    self.assertTrue(zsync._HASH_CACHE_DIRTY)
                    zsync._HASH_CACHE_DIRTY = False

                    # remove_cache_entry marks dirty only when entry exists.
                    zsync.remove_cache_entry(zsync.HASH_CACHE, str(sample_a))
                    self.assertFalse(zsync._HASH_CACHE_DIRTY)
                    zsync.remove_cache_entry(zsync.HASH_CACHE, str(sample_b))
                    self.assertTrue(zsync._HASH_CACHE_DIRTY)
                    zsync._HASH_CACHE_DIRTY = False

                    # rename_cache_prefix marks dirty only when entries move.
                    zsync.set_cached_hash(str(sample_in_dir), "h-dir", zsync.HASH_CACHE, sample_in_dir.stat())
                    zsync._HASH_CACHE_DIRTY = False
                    self.assertEqual(
                        zsync.rename_cache_prefix(zsync.HASH_CACHE, str(Path(td) / "missing"), str(Path(td) / "new")),
                        0,
                    )
                    self.assertFalse(zsync._HASH_CACHE_DIRTY)
                    self.assertEqual(
                        zsync.rename_cache_prefix(zsync.HASH_CACHE, str(sample_dir), str(Path(td) / "new_dir")),
                        1,
                    )
                    self.assertTrue(zsync._HASH_CACHE_DIRTY)
            finally:
                zsync._HASH_CACHE_DIRTY = orig_dirty

    def test_configure_runtime_logging_creates_daily_log_only_when_enabled(self):
        import zotero_sync_webdav as zsync

        orig_log_path = zsync.LOG_FILE_PATH
        try:
            with tempfile.TemporaryDirectory() as td:
                log_dir = Path(td) / "logs"
                date_file = log_dir / ".last_log_date"
                with mock.patch.object(zsync, "LOG_DIR", str(log_dir)), \
                        mock.patch.object(zsync, "LOG_DATE_FILE", str(date_file)):
                    disabled_path = zsync.configure_runtime_logging(enable_file_log=False)
                    self.assertIsNone(disabled_path)
                    self.assertIsNone(zsync.LOG_FILE_PATH)
                    self.assertFalse(log_dir.exists())

                    enabled_path = zsync.configure_runtime_logging(enable_file_log=True)
                    self.assertIsNotNone(enabled_path)
                    self.assertEqual(zsync.LOG_FILE_PATH, enabled_path)
                    self.assertTrue((log_dir / zsync.LOG_FILE_NAME).is_file())
                    self.assertTrue(date_file.is_file())
        finally:
            zsync.LOG_FILE_PATH = orig_log_path


if __name__ == "__main__":
    unittest.main()
