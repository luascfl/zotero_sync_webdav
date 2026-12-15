import fcntl
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

import zotero_sync_webdav as zsync
from zotero_sync_webdav import (
    SyncLockBusy,
    ensure_single_instance,
    resolve_single_instance_lock_dir,
)


class TestSingleInstanceLock(unittest.TestCase):
    def setUp(self):
        self._reset_lock_fd()

    def tearDown(self):
        self._reset_lock_fd()

    def _reset_lock_fd(self):
        fd = zsync.__dict__.pop("_SINGLE_INSTANCE_LOCK_FD", None)
        if isinstance(fd, int) and fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    def test_resolve_lock_dir_uses_valid_xdg_runtime_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg_dir = os.path.join(tmp, "xdg_runtime")
            os.mkdir(xdg_dir, 0o700)
            os.chmod(xdg_dir, 0o700)
            cache_dir = os.path.join(tmp, "cache")

            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": xdg_dir}, clear=False), \
                 patch.object(zsync, "CACHE_DIR", cache_dir):
                resolved = resolve_single_instance_lock_dir()

            self.assertEqual(resolved, xdg_dir)
            self.assertFalse(os.path.exists(cache_dir))

    def test_resolve_lock_dir_falls_back_to_cache_dir_when_xdg_unset_or_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing_xdg = os.path.join(tmp, "does_not_exist")
            cache_dir = os.path.join(tmp, "cache", "zotero_sync_webdav")

            for env_val in ("", missing_xdg):
                with self.subTest(xdg_runtime_dir=env_val):
                    with patch.dict(os.environ, {"XDG_RUNTIME_DIR": env_val}, clear=False), \
                         patch.object(zsync, "CACHE_DIR", cache_dir):
                        resolved = resolve_single_instance_lock_dir()

                    self.assertEqual(resolved, cache_dir)
                    self.assertTrue(os.path.isdir(cache_dir))
                    self.assertEqual(stat.S_IMODE(os.lstat(cache_dir).st_mode), 0o700)

    def test_resolve_lock_dir_rejects_non_private_or_other_owner_or_symlink_xdg(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, "cache")
            os.makedirs(cache_dir, mode=0o755, exist_ok=True)
            os.chmod(cache_dir, 0o755)

            # 1. Looser permissions (0o755)
            loose_xdg = os.path.join(tmp, "loose_xdg")
            os.mkdir(loose_xdg, 0o755)
            os.chmod(loose_xdg, 0o755)
            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": loose_xdg}, clear=False), \
                 patch.object(zsync, "CACHE_DIR", cache_dir):
                self.assertEqual(resolve_single_instance_lock_dir(), cache_dir)
                self.assertEqual(stat.S_IMODE(os.lstat(cache_dir).st_mode), 0o700)

            # 2. Symlink to a 0o700 directory
            target_dir = os.path.join(tmp, "real_xdg")
            os.mkdir(target_dir, 0o700)
            os.chmod(target_dir, 0o700)
            symlink_xdg = os.path.join(tmp, "symlink_xdg")
            os.symlink(target_dir, symlink_xdg)
            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": symlink_xdg}, clear=False), \
                 patch.object(zsync, "CACHE_DIR", cache_dir):
                self.assertEqual(resolve_single_instance_lock_dir(), cache_dir)

            # 3. Different owner UID
            fake_stat = os.stat_result((stat.S_IFDIR | 0o700, 0, 0, 1, os.getuid() + 1, 0, 0, 0, 0, 0))
            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": target_dir}, clear=False), \
                 patch.object(zsync, "CACHE_DIR", cache_dir), \
                 patch("os.lstat", return_value=fake_stat):
                self.assertEqual(resolve_single_instance_lock_dir(), cache_dir)

    def test_ensure_single_instance_success_flags_and_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg_dir = os.path.join(tmp, "xdg")
            os.mkdir(xdg_dir, 0o700)
            os.chmod(xdg_dir, 0o700)

            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": xdg_dir}, clear=False), \
                 patch("os.open", return_value=99) as mock_open, \
                 patch("fcntl.flock", return_value=None) as mock_flock, \
                 patch("os.close") as mock_close:
                ensure_single_instance()

            expected_path = os.path.join(xdg_dir, "zotero_sync_webdav.lock")
            expected_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            mock_open.assert_called_once_with(expected_path, expected_flags, 0o600)
            mock_flock.assert_called_once_with(99, fcntl.LOCK_EX | fcntl.LOCK_NB)
            mock_close.assert_not_called()
            # Clear mocked fd so tearDown doesn't close real fd 99
            zsync.__dict__.pop("_SINGLE_INSTANCE_LOCK_FD", None)

    def test_ensure_single_instance_collision_closes_fd(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg_dir = os.path.join(tmp, "xdg")
            os.mkdir(xdg_dir, 0o700)
            os.chmod(xdg_dir, 0o700)

            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": xdg_dir}, clear=False), \
                 patch("os.open", return_value=99), \
                 patch("fcntl.flock", side_effect=BlockingIOError("Resource temporarily unavailable")), \
                 patch("os.close") as mock_close:
                with self.assertRaises(SyncLockBusy) as cm:
                    ensure_single_instance()

            self.assertEqual(cm.exception.code, 1)
            mock_close.assert_called_once_with(99)
            self.assertNotIn("_SINGLE_INSTANCE_LOCK_FD", zsync.__dict__)

    def test_ensure_single_instance_flock_error_closes_fd(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg_dir = os.path.join(tmp, "xdg")
            os.mkdir(xdg_dir, 0o700)
            os.chmod(xdg_dir, 0o700)

            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": xdg_dir}, clear=False), \
                 patch("os.open", return_value=77), \
                 patch("fcntl.flock", side_effect=OSError("flock failed")), \
                 patch("os.close") as mock_close:
                ensure_single_instance()

            mock_close.assert_called_once_with(77)
            self.assertNotIn("_SINGLE_INSTANCE_LOCK_FD", zsync.__dict__)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "os.O_NOFOLLOW not available on this platform")
    def test_ensure_single_instance_rejects_symlink_lockfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg_dir = os.path.join(tmp, "xdg")
            os.mkdir(xdg_dir, 0o700)
            os.chmod(xdg_dir, 0o700)
            target_file = os.path.join(tmp, "outside_target")
            lock_path = os.path.join(xdg_dir, "zotero_sync_webdav.lock")
            os.symlink(target_file, lock_path)

            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": xdg_dir}, clear=False):
                ensure_single_instance()

            self.assertFalse(os.path.exists(target_file))
            self.assertNotIn("_SINGLE_INSTANCE_LOCK_FD", zsync.__dict__)

    def test_shared_tmpdir_lock_does_not_block_user_private_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            shared_tmp = os.path.join(tmp, "shared_tmp")
            os.mkdir(shared_tmp, 0o755)
            xdg_dir = os.path.join(tmp, "xdg")
            os.mkdir(xdg_dir, 0o700)
            os.chmod(xdg_dir, 0o700)

            shared_lock_path = os.path.join(shared_tmp, "zotero_sync_webdav.lock")
            shared_fd = os.open(shared_lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(shared_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch.dict(
                    os.environ,
                    {"TMPDIR": shared_tmp, "XDG_RUNTIME_DIR": xdg_dir},
                    clear=False,
                ):
                    ensure_single_instance()

                lock_path = os.path.join(xdg_dir, "zotero_sync_webdav.lock")
                self.assertTrue(os.path.exists(lock_path))
                self.assertEqual(stat.S_IMODE(os.lstat(lock_path).st_mode), 0o600)
            finally:
                os.close(shared_fd)


if __name__ == "__main__":
    unittest.main()
