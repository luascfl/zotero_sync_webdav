"""Tests for confining attachment path resolution to LOCAL_COPY_DIR and TARGET_FOLDER."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import zotero_storage_quota_audit as zaudit
import zotero_sync_webdav as zsync


class _StubZotero:
    def __init__(self, items=None):
        self._items = dict(items or {})
        self.updated = []

    def item(self, key):
        return self._items[key]

    def update_item(self, payload, last_modified=None):
        self.updated.append(dict(payload))
        key = payload.get("key")
        if key:
            self._items[key] = {"key": key, "data": dict(payload)}
        return True


class AttachmentPathConfinementTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name).resolve()
        self.local_storage = self.root / "storage"
        self.target_folder = self.root / "target"
        self.outside_dir = self.root / "outside"
        self.local_storage.mkdir()
        self.target_folder.mkdir()
        self.outside_dir.mkdir()

        self._orig_local = zsync.LOCAL_COPY_DIR
        self._orig_target = zsync.TARGET_FOLDER
        zsync.LOCAL_COPY_DIR = str(self.local_storage)
        zsync.TARGET_FOLDER = str(self.target_folder)

    def tearDown(self):
        zsync.LOCAL_COPY_DIR = self._orig_local
        zsync.TARGET_FOLDER = self._orig_target
        self._temp.cleanup()

    def test_is_safe_zotero_key(self):
        self.assertTrue(zsync.is_safe_zotero_key("ABCD1234"))
        self.assertTrue(zsync.is_safe_zotero_key("available"))
        for bad in ("", None, "../outside", "A/B", "A\\B", "..", ".", "AB CD", "AB\x00CD"):
            self.assertFalse(zsync.is_safe_zotero_key(bad), f"Expected invalid key: {bad!r}")

    def test_is_safe_storage_filename(self):
        self.assertTrue(zsync.is_safe_storage_filename("paper.pdf"))
        self.assertTrue(zsync.is_safe_storage_filename("Artigo - Silva 2024.pdf"))
        for bad in (
            "",
            None,
            "../canary.pdf",
            "../../outside/canary.pdf",
            "/abs/path/canary.pdf",
            "sub/canary.pdf",
            "sub\\canary.pdf",
            "C:\\Windows\\win.ini",
            "C:canary.pdf",
            "bad\x00.pdf",
            ".",
            "..",
            "foo..bar.pdf",
        ):
            self.assertFalse(zsync.is_safe_storage_filename(bad), f"Expected invalid filename: {bad!r}")

    def test_resolve_confined_path_enforces_boundary_and_symlinks(self):
        inside = self.target_folder / "sub" / "doc.pdf"
        inside.parent.mkdir(parents=True)
        inside.write_bytes(b"pdf")

        outside = self.outside_dir / "canary.pdf"
        outside.write_bytes(b"secret")

        escape_link = self.target_folder / "escape.pdf"
        escape_link.symlink_to(outside)

        self.assertEqual(
            zsync.resolve_confined_path(self.target_folder, "sub", "doc.pdf"),
            str(inside),
        )
        self.assertEqual(
            zsync.resolve_confined_path(self.target_folder, str(inside)),
            str(inside),
        )
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, "..", "outside", "canary.pdf"))
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, str(outside)))
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, str(escape_link)))
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, str(self.target_folder)))
        self.assertIsNone(zsync.resolve_confined_path("", "doc.pdf"))

    def test_get_attachment_file_path_allows_valid_storage_and_linked_paths(self):
        key_dir = self.local_storage / "ABCD1234"
        key_dir.mkdir()
        stored_pdf = key_dir / "paper.pdf"
        stored_pdf.write_bytes(b"pdf")

        linked_pdf = self.target_folder / "folder" / "my paper.pdf"
        linked_pdf.parent.mkdir()
        linked_pdf.write_bytes(b"pdf")

        item_storage = {
            "key": "ABCD1234",
            "data": {"itemType": "attachment", "linkMode": "imported_file", "path": "storage:paper.pdf"},
        }
        item_raw = {
            "key": "LINK1234",
            "data": {"itemType": "attachment", "linkMode": "linked_file", "path": str(linked_pdf)},
        }
        item_uri = {
            "key": "LINK5678",
            "data": {
                "itemType": "attachment",
                "linkMode": "linked_file",
                "path": f"file://{linked_pdf.as_posix().replace(' ', '%20')}",
            },
        }

        self.assertEqual(zsync.get_attachment_file_path(item_storage), str(stored_pdf))
        self.assertEqual(zsync.get_attachment_file_path(item_raw), str(linked_pdf))
        self.assertEqual(zsync.get_attachment_file_path(item_uri), str(linked_pdf))

    def test_get_attachment_file_path_rejects_traversal_abs_invalid_keys_and_symlinks(self):
        key_dir = self.local_storage / "ABCD1234"
        key_dir.mkdir()
        canary = self.outside_dir / "canary.pdf"
        canary.write_bytes(b"secret")

        rel_payload = os.path.relpath(canary, key_dir)
        storage_symlink = key_dir / "link.pdf"
        storage_symlink.symlink_to(canary)

        other_key_dir = self.local_storage / "OTHER999"
        other_key_dir.mkdir()
        other_pdf = other_key_dir / "other.pdf"
        other_pdf.write_bytes(b"other")
        cross_key_link = key_dir / "cross.pdf"
        cross_key_link.symlink_to(other_pdf)

        target_symlink = self.target_folder / "escape.pdf"
        target_symlink.symlink_to(canary)

        rejected_items = [
            {"key": "ABCD1234", "data": {"path": f"storage:{rel_payload}"}},
            {"key": "ABCD1234", "data": {"path": f"storage:{canary}"}},
            {"key": "ABCD1234", "data": {"path": "storage:../../outside/canary.pdf"}},
            {"key": "ABCD1234", "data": {"path": "storage:sub/canary.pdf"}},
            {"key": "ABCD1234", "data": {"path": "storage:C:\\canary.pdf"}},
            {"key": "ABCD1234", "data": {"path": "storage:link.pdf"}},
            {"key": "ABCD1234", "data": {"path": "storage:cross.pdf"}},
            {"key": "../outside", "data": {"path": "storage:canary.pdf"}},
            {"key": "AB/CD", "data": {"path": "storage:canary.pdf"}},
            {"key": "LINK1234", "data": {"path": str(canary)}},
            {"key": "LINK1234", "data": {"path": f"file://{canary.as_posix()}"}},
            {"key": "LINK1234", "data": {"path": "file://evil.example/share/canary.pdf"}},
            {"key": "LINK1234", "data": {"path": str(target_symlink)}},
        ]

        for item in rejected_items:
            self.assertIsNone(
                zsync.get_attachment_file_path(item),
                f"Expected None for unsafe item: {item!r}",
            )

    def test_web_cache_and_quota_audit_exclude_unsafe_paths(self):
        key_dir = self.local_storage / "ABCD1234"
        key_dir.mkdir()
        canary = self.outside_dir / "canary.pdf"
        canary.write_bytes(b"secret")

        rel_payload = os.path.relpath(canary, key_dir)
        item_rel = {
            "key": "ABCD1234",
            "data": {
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
                "path": f"storage:{rel_payload}",
            },
        }
        item_abs = {
            "key": "ABCD1234",
            "data": {
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
                "path": f"storage:{canary}",
            },
        }
        item_outside_linked = {
            "key": "LINK1234",
            "data": {
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "linked_file",
                "path": str(canary),
            },
        }
        item_bad_key = {
            "key": "../outside",
            "data": {
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
            },
        }

        for item in (item_rel, item_abs, item_outside_linked, item_bad_key):
            self.assertIsNone(zsync.get_web_cache_source_path(item))
            self.assertEqual(zsync.build_web_cache_candidates([item], {}), [])
            self.assertIsNone(zaudit.resolve_attachment_local_path(item))

    def test_rename_and_metadata_update_refuse_paths_outside_target_folder(self):
        canary_rename = self.outside_dir / "Cópia de canary.pdf"
        canary_rename.write_bytes(b"secret")
        expected_renamed = self.outside_dir / "canary.pdf"

        item_linked = {
            "key": "LINK1234",
            "data": {
                "key": "LINK1234",
                "version": 1,
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "linked_file",
                "title": canary_rename.name,
                "path": str(canary_rename),
            },
        }
        stub_zot = _StubZotero({"LINK1234": item_linked})

        changed = zsync.normalize_standalone_attachment_names(stub_zot, [item_linked], {})
        self.assertFalse(changed)
        self.assertTrue(canary_rename.exists())
        self.assertFalse(expected_renamed.exists())
        self.assertEqual(stub_zot.updated, [])

        # Direct call to rename_linked_attachment_file also refuses external path
        result = zsync.rename_linked_attachment_file(stub_zot, "LINK1234", str(canary_rename), "canary.pdf")
        self.assertEqual(result, str(canary_rename))
        self.assertTrue(canary_rename.exists())
        self.assertFalse(expected_renamed.exists())

        # Direct call to update_zotero_attachment_filename refuses persisting external linked_path
        self.assertFalse(
            zsync.update_zotero_attachment_filename(
                stub_zot, "LINK1234", "canary.pdf", item_linked, linked_path=str(expected_renamed)
            )
        )
        self.assertFalse(
            zsync.update_zotero_attachment_filename(stub_zot, "LINK1234", "canary.pdf", item_linked)
        )
        self.assertEqual(stub_zot.updated, [])

        # enforce_attachment_metadata_filenames also refuses external linked_file
        parent_item = {
            "key": "PARENT1",
            "data": {
                "key": "PARENT1",
                "title": "Artigo Teste",
                "creators": [{"lastName": "Silva", "creatorType": "author"}],
                "date": "2024",
            },
        }
        child_linked = {
            "key": "LINK9999",
            "data": {
                "key": "LINK9999",
                "version": 1,
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "linked_file",
                "parentItem": "PARENT1",
                "title": canary_rename.name,
                "path": str(canary_rename),
            },
        }
        stub_zot2 = _StubZotero({"LINK9999": child_linked})
        changed2 = zsync.enforce_attachment_metadata_filenames(
            stub_zot2, [child_linked], {"PARENT1": parent_item}, {"renamed_local": 0}
        )
        self.assertFalse(changed2)
        self.assertTrue(canary_rename.exists())
        self.assertEqual(stub_zot2.updated, [])

    def test_rename_local_attachment_returns_silently_when_key_dir_is_none(self):
        canary = self.outside_dir / "canary.pdf"
        canary.write_bytes(b"secret")
        escape_dir_link = self.local_storage / "LINKDIR1"
        escape_dir_link.symlink_to(self.outside_dir)

        stub_zot = _StubZotero({
            "LINKDIR1": {
                "key": "LINKDIR1",
                "data": {
                    "key": "LINKDIR1",
                    "version": 1,
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "filename": "canary.pdf",
                    "title": "canary.pdf",
                    "path": "storage:canary.pdf",
                },
            }
        })

        with self.assertNoLogs(level="WARNING"):
            result = zsync.rename_local_attachment(stub_zot, "LINKDIR1", str(canary), "renamed.pdf")

        self.assertEqual(result, str(canary))
        self.assertTrue(canary.exists())
        self.assertFalse((self.outside_dir / "renamed.pdf").exists())
        self.assertEqual(stub_zot.updated, [])

        # Also silent when LOCAL_COPY_DIR is empty so resolve_local_storage_key_dir returns None
        with mock.patch.object(zsync, "LOCAL_COPY_DIR", ""):
            with self.assertNoLogs(level="WARNING"):
                result_empty = zsync.rename_local_attachment(stub_zot, "ABCD1234", str(canary), "renamed.pdf")
        self.assertEqual(result_empty, str(canary))
        self.assertEqual(stub_zot.updated, [])

        # When key_dir is valid, an external current_path logs a confinement warning and is rejected
        valid_key_dir = self.local_storage / "ABCD1234"
        valid_key_dir.mkdir()
        with self.assertLogs(level="WARNING") as logs:
            result_ext = zsync.rename_local_attachment(stub_zot, "ABCD1234", str(canary), "renamed.pdf")
        self.assertEqual(result_ext, str(canary))
        self.assertTrue(any("LOCAL_COPY_DIR/ABCD1234" in msg for msg in logs.output))
        self.assertTrue(canary.exists())
        self.assertEqual(stub_zot.updated, [])

    def test_extract_pdf_content_preview_blocks_traversal_and_symlinks(self):
        key_dir = self.local_storage / "ABCD1234"
        key_dir.mkdir()
        canary = self.outside_dir / "canary.pdf"
        canary.write_bytes(b"%PDF-1.4")
        escape_link = key_dir / "escape.pdf"
        escape_link.symlink_to(canary)

        with mock.patch.object(zsync.subprocess, "run") as mock_run:
            self.assertEqual(
                zsync.extract_pdf_content_preview("ABCD1234", "../../outside/canary.pdf"),
                "(arquivo não encontrado no storage local)",
            )
            self.assertEqual(
                zsync.extract_pdf_content_preview("../outside", "canary.pdf"),
                "(arquivo não encontrado no storage local)",
            )
            self.assertEqual(
                zsync.extract_pdf_content_preview("ABCD1234", "escape.pdf"),
                "(arquivo não encontrado no storage local)",
            )
            mock_run.assert_not_called()

    def test_resolve_direct_local_pdf_accepts_regular_and_rejects_symlinks_and_unsafe_names(self):
        key_dir = self.local_storage / "ABCD1234"
        key_dir.mkdir()
        regular_pdf = key_dir / "paper.pdf"
        regular_pdf.write_bytes(b"%PDF-1.4 ok")

        canary = self.outside_dir / "canary.pdf"
        canary.write_bytes(b"%PDF-1.4 secret")
        escape_file_link = key_dir / "escape.pdf"
        escape_file_link.symlink_to(canary)

        escape_dir_link = self.local_storage / "LINKDIR1"
        escape_dir_link.symlink_to(self.outside_dir)

        resolved_base = str(self.local_storage.resolve())
        found_path, found_stat = zsync._resolve_direct_local_pdf(resolved_base, "ABCD1234", "paper.pdf")
        self.assertEqual(found_path, str(regular_pdf))
        self.assertIsInstance(found_stat, os.stat_result)
        self.assertEqual(found_stat.st_size, len(b"%PDF-1.4 ok"))

        # Symlink candidate PDF returns (None, None)
        self.assertEqual(
            zsync._resolve_direct_local_pdf(resolved_base, "ABCD1234", "escape.pdf"),
            (None, None),
        )
        # Symlink key directory returns (None, None) and resolve_local_storage_key_dir rejects it
        self.assertEqual(
            zsync._resolve_direct_local_pdf(resolved_base, "LINKDIR1", "canary.pdf"),
            (None, None),
        )
        self.assertIsNone(zsync.resolve_local_storage_key_dir("LINKDIR1"))

        # Unsafe keys and filenames are rejected before touching the filesystem
        for bad_key in ("../outside", "AB/CD", "", None):
            self.assertEqual(
                zsync._resolve_direct_local_pdf(resolved_base, bad_key, "paper.pdf"),
                (None, None),
            )
        for bad_name in ("../canary.pdf", "sub/paper.pdf", "notes.txt", "", None):
            self.assertEqual(
                zsync._resolve_direct_local_pdf(resolved_base, "ABCD1234", bad_name),
                (None, None),
            )

    def test_get_latest_pdf_path_skips_getmtime_for_single_pdf_and_rejects_escaping_symlinks(self):
        key_dir = self.local_storage / "SINGLE01"
        key_dir.mkdir()
        only_pdf = key_dir / "only.pdf"
        only_pdf.write_bytes(b"%PDF-1.4 single")

        with mock.patch.object(os.path, "getmtime", side_effect=AssertionError("should not call getmtime")):
            self.assertEqual(zsync.get_latest_pdf_path(str(key_dir)), str(only_pdf))

        # Escaping symlink PDF inside key_dir is rejected
        sym_dir = self.local_storage / "SYMLNK01"
        sym_dir.mkdir()
        canary = self.outside_dir / "secret.pdf"
        canary.write_bytes(b"%PDF-1.4 secret")
        (sym_dir / "escape.pdf").symlink_to(canary)
        self.assertIsNone(zsync.get_latest_pdf_path(str(sym_dir)))

        # Multiple regular PDFs still return the newest by mtime
        multi_dir = self.local_storage / "MULTI001"
        multi_dir.mkdir()
        older = multi_dir / "older.pdf"
        newer = multi_dir / "newer.pdf"
        older.write_bytes(b"%PDF-1.4 old")
        newer.write_bytes(b"%PDF-1.4 new")
        os.utime(older, (1700000000, 1700000000))
        os.utime(newer, (1700000500, 1700000500))
        self.assertEqual(zsync.get_latest_pdf_path(str(multi_dir)), str(newer))


if __name__ == "__main__":
    unittest.main()
