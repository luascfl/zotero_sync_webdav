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
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, "."))
        self.assertEqual(
            zsync.resolve_confined_path(self.target_folder, str(self.target_folder), allow_base=True),
            str(self.target_folder),
        )
        self.assertEqual(
            zsync.resolve_confined_path(self.target_folder, ".", allow_base=True),
            str(self.target_folder),
        )
        self.assertEqual(
            zsync.resolve_confined_path(self.target_folder),
            str(self.target_folder),
        )
        self.assertEqual(
            zsync.resolve_confined_path(self.target_folder, allow_base=True),
            str(self.target_folder),
        )
        self.assertIsNone(zsync.resolve_confined_path("", "doc.pdf"))
        self.assertIsNone(zsync.resolve_confined_path("   ", "doc.pdf"))
        self.assertIsNone(zsync.resolve_confined_path(None, "doc.pdf"))
        self.assertIsNone(zsync.resolve_confined_path(f"{self.target_folder}\x00bad", "doc.pdf"))
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, "sub", "doc\x00.pdf"))
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, "sub", None))
        self.assertIsNone(zsync.resolve_confined_path(self.target_folder, "sub", ""))

        # Parity between resolve_confined_path and _resolve_confined_root/_resolve_confined_from_root
        parity_cases = [
            (self.target_folder, ("sub", "doc.pdf"), False),
            (self.target_folder, (str(inside),), False),
            (self.target_folder, ("..", "outside", "canary.pdf"), False),
            (self.target_folder, (str(escape_link),), False),
            (self.target_folder, (str(self.target_folder),), False),
            (self.target_folder, (str(self.target_folder),), True),
            (self.target_folder, (), False),
            (self.target_folder, (), True),
            (self.target_folder, ("doc\x00.pdf",), False),
            (self.target_folder, (None,), False),
            ("   ", ("doc.pdf",), False),
            (None, ("doc.pdf",), False),
        ]
        for base_dir, parts, allow_base in parity_cases:
            base_root = zsync._resolve_confined_root(base_dir)
            self.assertEqual(
                zsync.resolve_confined_path(base_dir, *parts, allow_base=allow_base),
                zsync._resolve_confined_from_root(base_root, *parts, allow_base=allow_base),
                f"Parity mismatch for base_dir={base_dir!r}, parts={parts!r}, allow_base={allow_base!r}",
            )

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
            self.assertEqual(zsync.build_web_cache_candidates([item], {}), [])
            self.assertEqual(
                zsync.build_web_cache_candidates([item], {}, budget_bytes=zsync.WEB_CACHE_BUDGET_BYTES),
                [],
            )
            self.assertIsNone(zaudit.resolve_attachment_local_path(item))

        # Symlinked key directory or symlinked PDF escaping local_storage must also be rejected
        sym_key_dir = self.local_storage / "SYMLINK1"
        sym_key_dir.symlink_to(self.outside_dir)
        item_sym_dir = {
            "key": "SYMLINK1",
            "data": {
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
            },
        }
        escaped_pdf_dir = self.local_storage / "SYMPDF01"
        escaped_pdf_dir.mkdir()
        (escaped_pdf_dir / "leak.pdf").symlink_to(canary)
        item_sym_pdf = {
            "key": "SYMPDF01",
            "data": {
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
            },
        }
        item_sym_storage = {
            "key": "SYMPDF01",
            "data": {
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
                "path": "storage:leak.pdf",
            },
        }
        for item in (item_sym_dir, item_sym_pdf, item_sym_storage):
            self.assertEqual(
                zsync.build_web_cache_candidates([item], {}, budget_bytes=zsync.WEB_CACHE_BUDGET_BYTES),
                [],
            )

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
            for bad_key, bad_filename in (
                ("ABCD1234", "../../outside/canary.pdf"),
                ("../outside", "canary.pdf"),
                ("ABCD1234", "escape.pdf"),
            ):
                preview = zsync.extract_pdf_content_preview(bad_key, bad_filename)
                self.assertEqual(preview["status"], "unverified")
                self.assertEqual(preview["reason"], "unsafe_path")
                self.assertEqual(preview["text"], zsync.i18n.t("dup.preview_missing_local"))
            mock_run.assert_not_called()

    def test_duplicate_hash_verification_blocks_traversal_and_symlinks(self):
        key_dir = self.local_storage / "ABCD1234"
        key_dir.mkdir()
        canary = self.outside_dir / "canary.pdf"
        canary.write_bytes(b"%PDF-1.4 secret")
        (key_dir / "escape.pdf").symlink_to(canary)

        valid_dir = self.local_storage / "KEEP0001"
        valid_dir.mkdir()
        (valid_dir / "escape.pdf").write_bytes(b"%PDF-1.4 secret")

        keeper = {"key": "KEEP0001", "filename": "escape.pdf", "md5": ""}
        bad_candidates = [
            {"key": "ABCD1234", "filename": "../../outside/canary.pdf", "md5": ""},
            {"key": "../outside", "filename": "canary.pdf", "md5": ""},
            {"key": "ABCD1234", "filename": "escape.pdf", "md5": ""},
        ]

        with mock.patch.object(zsync, "compute_sha256", wraps=zsync.compute_sha256) as hash_spy:
            for cand in bad_candidates:
                classification, reason = zsync.classify_duplicate_candidate(keeper, cand)
                self.assertEqual(classification, "unverified")
                self.assertEqual(reason, "unsafe_path")

        # compute_sha256 must never be invoked for any escaping/symlinked path
        for call in hash_spy.call_args_list:
            hashed_path = str(call.args[0])
            self.assertNotIn("outside", hashed_path)
            self.assertNotIn("ABCD1234", hashed_path)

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

    def test_copy_to_local_storage_blocks_traversal_and_unsafe_names(self):
        src_pdf = self.target_folder / "inert.pdf"
        src_pdf.write_bytes(b"%PDF-1.4 inert")

        escaped_rel = self.root.parent / "escaped_storage_copy"
        escaped_abs = self.outside_dir / "abs_storage_copy"
        symlink_dir = self.local_storage / "SYMLNK02"
        symlink_dir.symlink_to(self.outside_dir)

        for bad_key in ("../../escaped_storage_copy", "../outside/escaped_storage_copy", str(escaped_abs), "AB/CD", "SYMLNK02", ""):
            self.assertIsNone(zsync.copy_to_local_storage(str(src_pdf), bad_key))

        # Unsafe basename rejected
        self.assertIsNone(zsync.copy_to_local_storage("..", "ABCD1234"))
        self.assertIsNone(zsync.copy_to_local_storage("foo..bar.pdf", "ABCD1234"))

        self.assertFalse(escaped_rel.exists())
        self.assertFalse((self.outside_dir / "escaped_storage_copy").exists())
        self.assertFalse(escaped_abs.exists())
        self.assertFalse((self.outside_dir / "inert.pdf").exists())

        # Valid alphanumeric key succeeds
        self.assertEqual(zsync.copy_to_local_storage(str(src_pdf), "ABCD1234"), "copied")
        self.assertTrue((self.local_storage / "ABCD1234" / "inert.pdf").is_file())

    def test_download_zotero_attachment_to_local_blocks_traversal_and_unsafe_filenames(self):
        dump_calls = []

        class _MockZot:
            def dump(self, key, filename=None, path=None):
                dump_calls.append((key, filename, path))
                out = Path(path) / filename
                out.write_bytes(b"%PDF-1.4 downloaded")

        mock_zot = _MockZot()
        escaped_abs = self.outside_dir / "abs_dl"

        for bad_key in ("../../escaped_storage_dl", "../outside/escaped_dl", str(escaped_abs), "A/B", ""):
            self.assertIsNone(
                zsync.download_zotero_attachment_to_local(mock_zot, {"key": bad_key, "data": {}}, "inert.pdf")
            )

        for bad_name in ("../../evil.pdf", "/tmp/evil.pdf", "sub/evil.pdf", "..", "foo..bar.pdf"):
            self.assertIsNone(
                zsync.download_zotero_attachment_to_local(mock_zot, {"key": "ABCD1234", "data": {}}, bad_name)
            )

        self.assertEqual(dump_calls, [])
        self.assertFalse((self.outside_dir / "escaped_dl").exists())
        self.assertFalse(escaped_abs.exists())

        # Valid key and filename succeeds
        downloaded = zsync.download_zotero_attachment_to_local(
            mock_zot, {"key": "ABCD1234", "data": {}}, "inert.pdf"
        )
        self.assertEqual(downloaded, str(self.local_storage / "ABCD1234" / "inert.pdf"))
        self.assertTrue(Path(downloaded).is_file())

    def test_collection_path_model_and_vault_directories_block_traversal(self):
        # sanitize_obsidian_folder_name must sanitize fallback too
        sanitized_fb = zsync.sanitize_obsidian_folder_name("...", "collection-/../../escaped_drive_col")
        self.assertNotIn("/", sanitized_fb)
        self.assertNotIn("\\", sanitized_fb)
        self.assertNotIn(sanitized_fb, ("", ".", ".."))
        self.assertEqual(zsync.sanitize_obsidian_folder_name("...", ".."), "collection")
        self.assertEqual(zsync.sanitize_obsidian_folder_name(".obsidian", "fb"), ".obsidian")

        # build_collection_path_model rejects invalid keys while preserving valid ones and collision suffixing
        collections = [
            {"key": "/../../escaped_drive_col", "data": {"name": "..."}},
            {"key": "../../escaped_rel_col", "data": {"name": "..."}},
            {"key": "COL00001", "data": {"name": "..."}},
            {"key": "COL00002", "data": {"name": "Pesquisa"}},
            {"key": "COL00003", "data": {"name": "Pesquisa"}},
        ]
        by_key, _children, _path_to_key = zsync.build_collection_path_model(collections)
        self.assertNotIn("/../../escaped_drive_col", by_key)
        self.assertNotIn("../../escaped_rel_col", by_key)
        self.assertEqual(by_key["COL00001"]["relative_path"], "collection-col00001")
        self.assertEqual(
            sorted([by_key["COL00002"]["relative_path"], by_key["COL00003"]["relative_path"]]),
            ["Pesquisa", "Pesquisa (2)"],
        )

        # ensure_unified_vault_collection_directories blocks crafted relative_path entries too
        crafted_by_key = {
            "BADABS": {"key": "BADABS", "relative_path": "/../../escaped_drive_col", "relative_parts": ["/../../escaped_drive_col"]},
            "BADREL": {"key": "BADREL", "relative_path": "../../escaped_rel_col", "relative_parts": ["..", "..", "escaped_rel_col"]},
            "GOOD01": {"key": "GOOD01", "relative_path": "ValidCol", "relative_parts": ["ValidCol"]},
        }
        stats = {}
        zsync.ensure_unified_vault_collection_directories(crafted_by_key, self.target_folder, stats)
        self.assertEqual(stats["created_unified_vault_collection_dirs"], 1)
        self.assertTrue((self.target_folder / "ValidCol").is_dir())
        self.assertFalse((self.outside_dir / "escaped_drive_col").exists())
        self.assertFalse((self.root.parent / "escaped_rel_col").exists())

    def test_materialize_zotero_attachments_to_drive_blocks_traversal(self):
        src_pdf = self.local_storage / "ABCD1234" / "inert.pdf"
        src_pdf.parent.mkdir(parents=True)
        src_pdf.write_bytes(b"%PDF-1.4 inert")

        escaped_col_dir = self.outside_dir / "escaped_mat_col"
        escaped_col_dir.mkdir()
        rel_escape = os.path.relpath(escaped_col_dir, self.target_folder).replace(os.sep, "/")

        crafted_by_key = {
            "COLBAD1": {"key": "COLBAD1", "relative_path": rel_escape, "relative_parts": rel_escape.split("/")},
            "COLBAD2": {"key": "COLBAD2", "relative_path": "/../../escaped_drive_col", "relative_parts": ["/../../escaped_drive_col"]},
        }
        parent_items = {
            "PAR00001": {"key": "PAR00001", "data": {"key": "PAR00001", "collections": ["COLBAD1"]}},
            "PAR00002": {"key": "PAR00002", "data": {"key": "PAR00002", "collections": ["COLBAD2"]}},
        }
        attachments = [
            {
                "key": "ABCD1234",
                "data": {"key": "ABCD1234", "parentItem": "PAR00001", "filename": "inert.pdf", "contentType": "application/pdf"},
            },
            {
                "key": "ABCD5678",
                "data": {"key": "ABCD5678", "parentItem": "PAR00002", "filename": "inert.pdf", "contentType": "application/pdf"},
            },
            {
                "key": "../../escaped_att",
                "data": {"key": "../../escaped_att", "filename": "inert.pdf", "contentType": "application/pdf"},
            },
        ]
        stats = {"downloaded_zotero": 0, "local_copies": 0, "errors": 0, "materialized_drive": 0, "mtime_ties": 0}
        mock_zot = mock.MagicMock()

        with self.assertLogs(level="WARNING") as captured_logs:
            zsync.materialize_zotero_attachments_to_drive(
                mock_zot,
                attachments,
                parent_items,
                crafted_by_key,
                {},
                {},
                {},
                {},
                {},
                {"ABCD1234": str(src_pdf), "ABCD5678": str(src_pdf), "../../escaped_att": str(src_pdf)},
                stats,
                [],
            )
        self.assertEqual(stats["materialized_drive"], 0)
        self.assertFalse((escaped_col_dir / "inert.pdf").exists())
        mock_zot.dump.assert_not_called()

        warning_messages = captured_logs.output
        self.assertEqual(
            sum("key=ABCD1234" in msg and "fora do limite permitido" in msg for msg in warning_messages),
            1,
        )
        self.assertEqual(
            sum("key=ABCD5678" in msg and "fora do limite permitido" in msg for msg in warning_messages),
            1,
        )
        self.assertEqual(
            sum("Chave Zotero inválida rejeitada" in msg and "../../escaped_att" in msg for msg in warning_messages),
            1,
        )

    def test_mirror_zotero_collections_to_obsidian_blocks_traversal(self):
        obsidian_root = self.root / "obsidian"
        obsidian_root.mkdir()

        class _ColZot:
            def __init__(self, cols):
                self._cols = cols

            def collections(self):
                return self._cols

            def everything(self, payload):
                return payload

        bad_zot = _ColZot([
            {"key": "/../../escaped_obsidian_col", "data": {"name": "..."}},
            {"key": "../../escaped_obsidian_rel", "data": {"name": "..."}},
            {"key": "VALID001", "data": {"name": "Leituras"}},
        ])
        result = zsync.mirror_zotero_collections_to_obsidian(bad_zot, obsidian_root, apply_changes=True)
        self.assertEqual(result["created"], 1)
        self.assertTrue((obsidian_root / "Leituras").is_dir())
        self.assertFalse((self.root.parent / "escaped_obsidian_rel").exists())

        # Even if build_collection_path_model were to yield unsafe parts, mirror_subtree refuses them
        crafted_by_key = {
            "BAD00001": {
                "key": "BAD00001",
                "name": "bad",
                "parent": None,
                "relative_parts": ["..", "..", "escaped_obsidian_direct"],
                "relative_path": "../../escaped_obsidian_direct",
            }
        }
        crafted_children = {None: ["BAD00001"]}
        with mock.patch.object(zsync, "build_collection_path_model", return_value=(crafted_by_key, crafted_children, {})):
            res2 = zsync.mirror_zotero_collections_to_obsidian(_ColZot([]), obsidian_root, apply_changes=True)
        self.assertEqual(res2["created"], 0)
        self.assertFalse((self.root.parent / "escaped_obsidian_direct").exists())

    def test_relocate_drive_file_blocks_paths_outside_target_folder(self):
        drive_src = self.target_folder / "move_me.pdf"
        drive_src.write_bytes(b"%PDF-1.4 move")
        outside_src = self.outside_dir / "outside.pdf"
        outside_src.write_bytes(b"%PDF-1.4 outside")

        stats = {"renamed_webdav": 0, "pruned_drive_duplicates": 0}
        escaped_dest = os.path.join(str(self.target_folder), "..", "..", "escaped_relocate", "move_me.pdf")

        # Traversal destination rejected
        self.assertEqual(zsync.relocate_drive_file(str(drive_src), escaped_dest, None, stats), str(drive_src))
        self.assertTrue(drive_src.exists())
        self.assertFalse(Path(escaped_dest).exists())
        self.assertFalse(Path(escaped_dest).parent.exists())

        # Absolute destination outside TARGET_FOLDER rejected
        abs_dest = str(self.outside_dir / "moved.pdf")
        self.assertEqual(zsync.relocate_drive_file(str(drive_src), abs_dest, None, stats), str(drive_src))
        self.assertTrue(drive_src.exists())
        self.assertFalse(Path(abs_dest).exists())

        # Source outside TARGET_FOLDER rejected
        inside_dest = str(self.target_folder / "pulled_in.pdf")
        self.assertEqual(zsync.relocate_drive_file(str(outside_src), inside_dest, None, stats), str(outside_src))
        self.assertTrue(outside_src.exists())
        self.assertFalse(Path(inside_dest).exists())
        self.assertEqual(stats["renamed_webdav"], 0)

        # Valid relocation inside TARGET_FOLDER succeeds
        valid_dest = str(self.target_folder / "sub" / "move_me.pdf")
        self.assertEqual(zsync.relocate_drive_file(str(drive_src), valid_dest, None, stats), valid_dest)
        self.assertTrue(Path(valid_dest).is_file())
        self.assertFalse(drive_src.exists())
        self.assertEqual(stats["renamed_webdav"], 1)

    def test_relocate_drive_file_if_needed_confined_rejected_and_scan_invalidation(self):
        drive_src = self.target_folder / "paper.pdf"
        drive_src.write_bytes(b"%PDF-1.4 confined")
        stats = {"renamed_webdav": 0, "pruned_drive_duplicates": 0}

        # No-op when relative_drive_path already matches desired_relpath
        drive_scan = mock.MagicMock()
        result = zsync._relocate_drive_file_if_needed(
            str(drive_src),
            "paper.pdf",
            "paper.pdf",
            None,
            stats,
            "KEY00001",
            drive_scan=drive_scan,
        )
        self.assertEqual(result, str(drive_src))
        drive_scan.invalidate.assert_not_called()
        self.assertEqual(stats["renamed_webdav"], 0)

        # Rejected path outside TARGET_FOLDER keeps file_path, skips invalidate, and emits [PATH] warning
        drive_scan = mock.MagicMock()
        escaped_relpath = "../../escaped_relocate/paper.pdf"
        with self.assertLogs(level="WARNING") as logs:
            result = zsync._relocate_drive_file_if_needed(
                str(drive_src),
                "paper.pdf",
                escaped_relpath,
                None,
                stats,
                "KEY00002",
                drive_scan=drive_scan,
            )
        self.assertEqual(result, str(drive_src))
        self.assertTrue(drive_src.exists())
        drive_scan.invalidate.assert_not_called()
        self.assertEqual(stats["renamed_webdav"], 0)
        self.assertTrue(
            any(
                "[PATH] Caminho destino no Drive fora do limite permitido rejeitado: key=KEY00002 relpath='../../escaped_relocate/paper.pdf'"
                in msg
                for msg in logs.output
            )
        )

        # Unchanged path from relocate_drive_file does not invalidate drive_scan
        drive_scan = mock.MagicMock()
        with mock.patch.object(zsync, "relocate_drive_file", return_value=str(drive_src)) as mock_reloc:
            result = zsync._relocate_drive_file_if_needed(
                str(drive_src),
                "paper.pdf",
                "sub/paper.pdf",
                "deadbeef",
                stats,
                "KEY00003",
                drive_scan=drive_scan,
            )
        self.assertEqual(result, str(drive_src))
        mock_reloc.assert_called_once()
        drive_scan.invalidate.assert_not_called()

        # Valid confined relocation moves file and invalidates drive_scan
        drive_scan = mock.MagicMock()
        expected_dest = str(self.target_folder / "sub" / "paper.pdf")
        result = zsync._relocate_drive_file_if_needed(
            str(drive_src),
            "paper.pdf",
            "sub/paper.pdf",
            None,
            stats,
            "KEY00004",
            drive_scan=drive_scan,
        )
        self.assertEqual(result, expected_dest)
        self.assertTrue(Path(expected_dest).is_file())
        self.assertFalse(drive_src.exists())
        self.assertEqual(stats["renamed_webdav"], 1)
        drive_scan.invalidate.assert_called_once_with()

    def test_build_local_storage_index_ignores_unsafe_keys(self):
        outside_pdf = self.outside_dir / "secret.pdf"
        outside_pdf.write_bytes(b"%PDF-1.4 secret")
        existing = {
            "secret.pdf": {"key": "../outside", "original": "secret.pdf"},
        }
        hash_index, key_to_path = zsync.build_local_storage_index(existing)
        self.assertEqual(hash_index, {})
        self.assertEqual(key_to_path, {})


if __name__ == "__main__":
    unittest.main()
