import importlib
import os
import tempfile
import unittest
from pathlib import Path


_TEMP_DIR = tempfile.TemporaryDirectory()
_TARGET_DIR = Path(_TEMP_DIR.name) / "target"
_TARGET_DIR.mkdir()
_ENV_FILE = Path(_TEMP_DIR.name) / "zotero_sync.env"
_ENV_FILE.write_text(
    "ZOTERO_LIBRARY_ID=1\n"
    "ZOTERO_LIBRARY_TYPE=user\n"
    "ZOTERO_API_KEY=dummy\n"
    f"ZOTERO_SYNC_TARGET_FOLDER={_TARGET_DIR}\n",
    encoding="utf-8",
)
os.environ["ZOTERO_ENV_FILE"] = str(_ENV_FILE)

audit = importlib.import_module("zotero_storage_quota_audit")


class StorageQuotaAuditTests(unittest.TestCase):
    def test_human_size_formats_units(self):
        self.assertEqual(audit.human_size(512), "512 B")
        self.assertEqual(audit.human_size(2048), "2.0 KB")
        self.assertEqual(audit.human_size(1024 * 1024), "1.0 MB")
        self.assertEqual(audit.human_size(None), "desconhecido")

    def test_managed_attachment_backend_uses_webdav_setting(self):
        settings = {"protocol": "webdav"}
        self.assertEqual(audit.managed_attachment_backend("imported_file", settings), "webdav")
        self.assertEqual(audit.managed_attachment_backend("linked_file", settings), "linked")

    def test_counts_toward_remote_storage(self):
        self.assertTrue(audit.counts_toward_remote_storage({"data": {"linkMode": "imported_file"}}))
        self.assertTrue(audit.counts_toward_remote_storage({"data": {"linkMode": "imported_url"}}))
        self.assertFalse(audit.counts_toward_remote_storage({"data": {"linkMode": "linked_file"}}))
        self.assertFalse(audit.counts_toward_remote_storage({"data": {"linkMode": "linked_url"}}))

    def test_parse_pref_value_extracts_strings(self):
        line = 'user_pref("extensions.zotero.sync.storage.protocol", "webdav");'
        self.assertEqual(audit.parse_pref_value(line), "webdav")

    def test_get_desktop_storage_settings_reads_protocol(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            profile = Path(temp_dir)
            prefs = profile / "prefs.js"
            prefs.write_text(
                'user_pref("extensions.zotero.sync.storage.protocol", "webdav");\n'
                'user_pref("extensions.zotero.sync.storage.url", "app.koofr.net/dav/Koofr");\n',
                encoding="utf-8",
            )
            original = audit.zsync.resolve_zotero_profile_dir
            audit.zsync.resolve_zotero_profile_dir = lambda: profile
            try:
                settings = audit.get_desktop_storage_settings()
            finally:
                audit.zsync.resolve_zotero_profile_dir = original
            self.assertEqual(settings["protocol"], "webdav")
            self.assertEqual(settings["url"], "app.koofr.net/dav/Koofr")

    def test_resolve_attachment_local_path_uses_linked_file_path(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "arquivo.pdf"
            file_path.write_bytes(b"pdf")
            item = {
                "key": "ATT1",
                "data": {
                    "key": "ATT1",
                    "itemType": "attachment",
                    "linkMode": "linked_file",
                    "contentType": "application/pdf",
                    "path": str(file_path),
                    "title": "arquivo.pdf",
                },
            }
            original_target = audit.zsync.TARGET_FOLDER
            audit.zsync.TARGET_FOLDER = temp_dir
            try:
                self.assertEqual(audit.resolve_attachment_local_path(item), str(file_path.resolve()))
            finally:
                audit.zsync.TARGET_FOLDER = original_target

    def test_build_attachment_audit_row_inherits_parent_metadata(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "arquivo.pdf"
            file_path.write_bytes(b"12345")
            item = {
                "key": "ATT1",
                "data": {
                    "key": "ATT1",
                    "itemType": "attachment",
                    "linkMode": "linked_file",
                    "contentType": "application/pdf",
                    "path": str(file_path),
                    "title": "arquivo.pdf",
                    "parentItem": "PARENT1",
                },
            }
            parents = {
                "PARENT1": {
                    "data": {
                        "title": "Artigo X",
                        "collections": ["COL1"],
                    }
                }
            }
            original_target = audit.zsync.TARGET_FOLDER
            audit.zsync.TARGET_FOLDER = temp_dir
            try:
                row = audit.build_attachment_audit_row(item, parents, {"protocol": "webdav"})
            finally:
                audit.zsync.TARGET_FOLDER = original_target
            self.assertEqual(row["parent_title"], "Artigo X")
            self.assertEqual(row["collections"], ["COL1"])
            self.assertTrue(row["local_exists"])
            self.assertEqual(row["size_bytes"], 5)
            self.assertEqual(row["managed_backend"], "linked")

    def test_summarize_rows_accumulates_managed_backend_sizes(self):
        rows = [
            {
                "link_mode": "imported_file",
                "managed_backend": "webdav",
                "size_bytes": 100,
                "counts_toward_remote_storage": True,
            },
            {
                "link_mode": "imported_file",
                "managed_backend": "webdav",
                "size_bytes": None,
                "counts_toward_remote_storage": True,
            },
            {
                "link_mode": "linked_file",
                "managed_backend": "linked",
                "size_bytes": 500,
                "counts_toward_remote_storage": False,
            },
        ]
        summary = audit.summarize_rows(rows, {"protocol": "webdav"})

        self.assertEqual(summary["attachment_total"], 3)
        self.assertEqual(summary["managed_backend_name"], "webdav")
        self.assertEqual(summary["managed_backend_total_bytes"], 100)
        self.assertEqual(summary["managed_backend_known_size_count"], 1)
        self.assertEqual(summary["managed_backend_missing_local_count"], 1)
        self.assertEqual(summary["mode_breakdown"]["imported_file"]["count"], 2)
        self.assertEqual(summary["backend_breakdown"]["linked"]["total_size_bytes"], 500)

    def test_main_succeeds_when_target_folder_is_unset(self):
        import contextlib
        import io
        from unittest import mock

        fake_client = mock.MagicMock()
        fake_client.key_info.return_value = {"username": "tester"}
        out = io.StringIO()

        with mock.patch.object(audit.zsync, "load_config"), \
                mock.patch.object(audit.zsync, "LIBRARY_ID", "12345"), \
                mock.patch.object(audit.zsync, "LIBRARY_TYPE", "user"), \
                mock.patch.object(audit.zsync, "API_KEY", "secret-key"), \
                mock.patch.object(audit.zsync, "TARGET_FOLDER_RAW", ""), \
                mock.patch.object(audit.zsync.zotero, "Zotero", return_value=fake_client), \
                mock.patch.object(audit.zsync, "collect_all_attachments", return_value=([], {}, {})), \
                mock.patch.object(audit.zsync, "collect_all_bibliographic_items", return_value=[]), \
                mock.patch.object(audit, "get_desktop_storage_settings", return_value={"protocol": "webdav", "url": ""}), \
                mock.patch("sys.argv", ["zotero_storage_quota_audit.py", "--json"]), \
                contextlib.redirect_stdout(out):
            audit.main()

        fake_client.key_info.assert_called_once()
        self.assertIn('"attachment_total": 0', out.getvalue())


if __name__ == "__main__":
    unittest.main()
