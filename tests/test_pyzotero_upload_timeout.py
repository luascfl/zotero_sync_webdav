import inspect
import os
import unittest
from unittest.mock import MagicMock, patch

import zotero_sync_webdav as zsync


class PyzoteroUploadTimeoutTests(unittest.TestCase):
    """Regression coverage for native pyzotero upload_timeout and httpx shim removal."""

    def test_obsolete_httpx_shim_is_removed(self):
        self.assertFalse(hasattr(zsync, "configure_pyzotero_upload_transport"))

    def test_installed_pyzotero_supports_native_upload_timeout(self):
        params = inspect.signature(zsync.zotero.Zotero.__init__).parameters
        self.assertIn("upload_timeout", params)

    def test_resolve_pyzotero_upload_timeout_maps_positive_and_zero_values(self):
        self.assertEqual(zsync.resolve_pyzotero_upload_timeout(900), 900)
        self.assertEqual(zsync.resolve_pyzotero_upload_timeout(45), 45)
        self.assertIsNone(zsync.resolve_pyzotero_upload_timeout(0))
        self.assertIsNone(zsync.resolve_pyzotero_upload_timeout(-5))

        with patch.dict(os.environ, {"ZOTERO_UPLOAD_TIMEOUT_SECONDS": "300"}, clear=False):
            parsed = zsync.get_env_int(
                "ZOTERO_UPLOAD_TIMEOUT_SECONDS",
                zsync.PYZOTERO_UPLOAD_TIMEOUT_SECONDS_DEFAULT,
            )
            self.assertEqual(zsync.resolve_pyzotero_upload_timeout(parsed), 300)

        with patch.dict(os.environ, {"ZOTERO_UPLOAD_TIMEOUT_SECONDS": "0"}, clear=False):
            parsed = zsync.get_env_int(
                "ZOTERO_UPLOAD_TIMEOUT_SECONDS",
                zsync.PYZOTERO_UPLOAD_TIMEOUT_SECONDS_DEFAULT,
            )
            self.assertIsNone(zsync.resolve_pyzotero_upload_timeout(parsed))

    def test_run_sync_mode_starts_past_lock_acquisition_without_httpx_shim(self):
        with (
            patch.object(zsync, "ensure_single_instance") as mock_lock,
            patch.object(zsync, "purge_quarantine") as mock_purge_q,
            patch.object(zsync, "purge_old_logs") as mock_purge_logs,
            patch.object(zsync, "publish_sync_status") as mock_publish,
            patch.object(
                zsync, "preflight_checks", return_value=["preflight stopped"]
            ) as mock_preflight,
        ):
            with self.assertRaises(SystemExit) as raised:
                zsync.run_sync_mode(
                    notification_policy={
                        "announce_start": False,
                        "progress": False,
                        "completion": False,
                    }
                )

        self.assertEqual(raised.exception.code, 1)
        mock_lock.assert_called_once_with()
        mock_purge_q.assert_called_once_with()
        mock_purge_logs.assert_called_once_with()
        mock_preflight.assert_called_once_with()
        mock_publish.assert_called_once()

    def test_connect_zotero_client_propagates_positive_upload_timeout(self):
        fake_client = MagicMock()
        with (
            patch.object(zsync, "check_environment_requirements") as mock_check,
            patch.object(zsync, "LIBRARY_ID", "12345"),
            patch.object(zsync, "LIBRARY_TYPE", "user"),
            patch.object(zsync, "API_KEY", "secret-key"),
            patch.object(zsync, "PYZOTERO_UPLOAD_TIMEOUT_SECONDS", 600),
            patch.object(zsync.zotero, "Zotero", return_value=fake_client) as mock_zotero,
        ):
            client = zsync.connect_zotero_client(require_target=False)

        self.assertIs(client, fake_client)
        mock_check.assert_called_once_with(require_target=False)
        mock_zotero.assert_called_once_with(
            "12345",
            "user",
            "secret-key",
            upload_timeout=600,
        )
        fake_client.key_info.assert_called_once_with()

    def test_connect_zotero_client_propagates_none_when_upload_timeout_is_zero(self):
        fake_client = MagicMock()
        with (
            patch.object(zsync, "check_environment_requirements"),
            patch.object(zsync, "LIBRARY_ID", "12345"),
            patch.object(zsync, "LIBRARY_TYPE", "user"),
            patch.object(zsync, "API_KEY", "secret-key"),
            patch.object(zsync, "PYZOTERO_UPLOAD_TIMEOUT_SECONDS", 0),
            patch.object(zsync.zotero, "Zotero", return_value=fake_client) as mock_zotero,
        ):
            client = zsync.connect_zotero_client(require_target=False)

        self.assertIs(client, fake_client)
        mock_zotero.assert_called_once_with(
            "12345",
            "user",
            "secret-key",
            upload_timeout=None,
        )
        fake_client.key_info.assert_called_once_with()

    def test_reconcile_zotero_web_cache_propagates_positive_upload_timeout(self):
        fake_cache_client = MagicMock()
        stats = {}
        with (
            patch.object(zsync, "web_cache_enabled", return_value=True),
            patch.object(zsync, "WEB_CACHE_GROUP_ID", "99999"),
            patch.object(zsync, "API_KEY", "secret-key"),
            patch.object(zsync, "PYZOTERO_UPLOAD_TIMEOUT_SECONDS", 420),
            patch.object(zsync, "build_web_cache_candidates", return_value=[]),
            patch.object(zsync, "collect_web_cache_parent_items", return_value=[]),
            patch.object(zsync.zotero, "Zotero", return_value=fake_cache_client) as mock_zotero,
        ):
            zsync.reconcile_zotero_web_cache([], {}, stats)

        mock_zotero.assert_called_once_with(
            "99999",
            "group",
            "secret-key",
            upload_timeout=420,
        )

    def test_reconcile_zotero_web_cache_propagates_none_when_upload_timeout_is_zero(self):
        fake_cache_client = MagicMock()
        stats = {}
        with (
            patch.object(zsync, "web_cache_enabled", return_value=True),
            patch.object(zsync, "WEB_CACHE_GROUP_ID", "99999"),
            patch.object(zsync, "API_KEY", "secret-key"),
            patch.object(zsync, "PYZOTERO_UPLOAD_TIMEOUT_SECONDS", 0),
            patch.object(zsync, "build_web_cache_candidates", return_value=[]),
            patch.object(zsync, "collect_web_cache_parent_items", return_value=[]),
            patch.object(zsync.zotero, "Zotero", return_value=fake_cache_client) as mock_zotero,
        ):
            zsync.reconcile_zotero_web_cache([], {}, stats)

        mock_zotero.assert_called_once_with(
            "99999",
            "group",
            "secret-key",
            upload_timeout=None,
        )


if __name__ == "__main__":
    unittest.main()
