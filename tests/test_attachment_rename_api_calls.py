"""Regression tests for passing in-memory items and skipping post-write zot.item refetches."""
import copy
import hashlib
import os
import shutil
import tempfile
import types
import unittest
from unittest.mock import patch

from pyzotero import zotero_errors

import zotero_sync_webdav as zsync


class CountingZotero:
    """Test double that tracks GET (item) and PATCH (update_item) calls and enforces versions."""

    def __init__(
        self,
        items: list[dict] | None = None,
        *,
        set_request_headers: bool = True,
        fail_412_times: int = 0,
        fail_always: bool = False,
        server_version_bump_on_412: int = 5,
    ):
        self.items_by_key = {
            (it.get("key") or it["data"]["key"]): copy.deepcopy(it)
            for it in (items or [])
        }
        self.set_request_headers = set_request_headers
        self.fail_412_times = fail_412_times
        self.fail_always = fail_always
        self.server_version_bump_on_412 = server_version_bump_on_412
        self.item_calls: list[str] = []
        self.update_calls: list[dict] = []

    def item(self, key: str) -> dict:
        self.item_calls.append(key)
        return copy.deepcopy(self.items_by_key[key])

    def update_item(self, payload: dict, last_modified=None) -> bool:
        bad = set(payload) & zsync.ZOTERO_READONLY_UPDATE_FIELDS
        if bad:
            raise ValueError(f"Invalid keys present: {', '.join(sorted(bad))}")
        self.update_calls.append(copy.deepcopy(payload))
        key = payload["key"]

        if self.fail_always:
            raise zotero_errors.PreConditionFailedError("Code: 412 Precondition Failed")

        if self.fail_412_times > 0:
            self.fail_412_times -= 1
            stored = self.items_by_key[key]
            bumped = int(stored["data"].get("version", 1)) + self.server_version_bump_on_412
            stored["version"] = bumped
            stored["data"]["version"] = bumped
            raise zotero_errors.PreConditionFailedError("Code: 412 Precondition Failed")

        stored = self.items_by_key.get(key)
        if stored is not None:
            server_ver = int(stored["data"].get("version", 1))
            sent_ver = int(payload.get("version", 0))
            if sent_ver != server_ver:
                raise zotero_errors.PreConditionFailedError(
                    f"Code: 412 Precondition Failed (sent {sent_ver}, server {server_ver})"
                )
            new_ver = server_ver + 1
        else:
            new_ver = int(payload.get("version", 1)) + 1

        updated_data = copy.deepcopy(payload)
        updated_data["version"] = new_ver
        self.items_by_key[key] = {"key": key, "version": new_ver, "data": updated_data}
        if self.set_request_headers:
            self.request = types.SimpleNamespace(
                headers={"Last-Modified-Version": str(new_ver)}
            )
        return True


def make_attachment(
    key: str,
    filename: str,
    *,
    link_mode: str = "imported_file",
    path: str | None = None,
    parent: str | None = None,
    version: int = 3,
    date_modified: str = "2026-01-01T00:00:00Z",
) -> dict:
    data = {
        "key": key,
        "version": version,
        "itemType": "attachment",
        "linkMode": link_mode,
        "contentType": "application/pdf",
        "title": filename,
        "collections": [],
        "lastRead": "2026-10-07T00:00:00Z",
        "dateAdded": "2025-01-01T00:00:00Z",
        "dateModified": date_modified,
    }
    if link_mode == "linked_file":
        data["path"] = path or f"/tmp/{filename}"
    else:
        data["filename"] = filename
        data["path"] = path or f"storage:{filename}"
    if parent:
        data["parentItem"] = parent
    return {"key": key, "version": version, "data": data}


class AttachmentRenameApiCallTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)
        self.orig_local_copy_dir = zsync.LOCAL_COPY_DIR
        self.orig_target_folder = zsync.TARGET_FOLDER
        zsync.LOCAL_COPY_DIR = self.tmpdir
        zsync.TARGET_FOLDER = self.tmpdir
        self.addCleanup(self._restore_paths)
        self.orig_hash_cache = dict(zsync.HASH_CACHE)
        zsync.HASH_CACHE.clear()
        self.addCleanup(self._restore_hash_cache)

    def _restore_paths(self):
        zsync.LOCAL_COPY_DIR = self.orig_local_copy_dir
        zsync.TARGET_FOLDER = self.orig_target_folder

    def _restore_hash_cache(self):
        zsync.HASH_CACHE.clear()
        zsync.HASH_CACHE.update(self.orig_hash_cache)

    def test_update_zotero_attachment_filename_uses_in_memory_item_with_zero_gets(self):
        item = make_attachment("ATT1", "Cópia de Doc.pdf", version=3)
        zot = CountingZotero([item])

        ok = zsync.update_zotero_attachment_filename(zot, "ATT1", "Doc.pdf", item=item)

        self.assertTrue(ok)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 1)
        self.assertEqual(item["data"]["filename"], "Doc.pdf")
        self.assertEqual(item["data"]["title"], "Doc.pdf")
        self.assertEqual(item["data"]["path"], "storage:Doc.pdf")
        self.assertEqual(item["version"], 4)
        self.assertEqual(item["data"]["version"], 4)

        # Back-to-back update reuses updated version 4 without any GET or 412
        ok2 = zsync.update_zotero_attachment_filename(zot, "ATT1", "Doc Final.pdf", item=item)
        self.assertTrue(ok2)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 2)
        self.assertEqual(zot.update_calls[1]["version"], 4)
        self.assertEqual(item["version"], 5)
        self.assertEqual(item["data"]["version"], 5)

    def test_update_zotero_attachment_filename_without_request_attribute_still_succeeds(self):
        item = make_attachment("ATT1", "Old.pdf", version=3)
        zot = CountingZotero([item], set_request_headers=False)

        ok = zsync.update_zotero_attachment_filename(zot, "ATT1", "New.pdf", item=item)

        self.assertTrue(ok)
        self.assertFalse(hasattr(zot, "request"))
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 1)
        self.assertEqual(item["data"]["filename"], "New.pdf")
        self.assertEqual(item["data"]["title"], "New.pdf")

    def test_update_zotero_attachment_filename_without_item_fetches_once_and_skips_post_refetch(self):
        item = make_attachment("ATT1", "Old.pdf", version=3)
        zot = CountingZotero([item])

        ok = zsync.update_zotero_attachment_filename(zot, "ATT1", "New.pdf")

        self.assertTrue(ok)
        self.assertEqual(zot.item_calls, ["ATT1"])
        self.assertEqual(len(zot.update_calls), 1)

    def test_rename_local_attachment_with_in_memory_item_makes_zero_gets(self):
        att_dir = os.path.join(self.tmpdir, "ATT1")
        os.makedirs(att_dir)
        old_path = os.path.join(att_dir, "Cópia de Doc.pdf")
        with open(old_path, "wb") as fh:
            fh.write(b"%PDF-1.4 sample")
        zsync.HASH_CACHE[old_path] = {"hash": "abc123", "mtime": 1.0, "size": 15}

        item = make_attachment("ATT1", "Cópia de Doc.pdf", version=3)
        zot = CountingZotero([item])

        new_path = zsync.rename_local_attachment(zot, "ATT1", old_path, "Doc.pdf", item=item)

        expected_path = os.path.join(att_dir, "Doc.pdf")
        self.assertEqual(new_path, expected_path)
        self.assertTrue(os.path.exists(expected_path))
        self.assertFalse(os.path.exists(old_path))
        self.assertIn(expected_path, zsync.HASH_CACHE)
        self.assertNotIn(old_path, zsync.HASH_CACHE)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 1)
        self.assertEqual(item["data"]["version"], 4)

    def test_rename_local_attachment_without_item_is_backward_compatible(self):
        att_dir = os.path.join(self.tmpdir, "ATT1")
        os.makedirs(att_dir)
        old_path = os.path.join(att_dir, "Old.pdf")
        with open(old_path, "wb") as fh:
            fh.write(b"%PDF-1.4 sample")

        item = make_attachment("ATT1", "Old.pdf", version=3)
        zot = CountingZotero([item])

        new_path = zsync.rename_local_attachment(zot, "ATT1", old_path, "New.pdf")

        self.assertEqual(new_path, os.path.join(att_dir, "New.pdf"))
        self.assertEqual(zot.item_calls, ["ATT1"])
        self.assertEqual(len(zot.update_calls), 1)

    def test_rename_linked_attachment_file_with_in_memory_item_makes_zero_gets(self):
        old_path = os.path.join(self.tmpdir, "Cópia de Linked.pdf")
        with open(old_path, "wb") as fh:
            fh.write(b"%PDF-1.4 linked")
        zsync.HASH_CACHE[old_path] = {"hash": "def456", "mtime": 1.0, "size": 15}

        item = make_attachment(
            "LNK1", "Cópia de Linked.pdf", link_mode="linked_file", path=old_path, version=7
        )
        zot = CountingZotero([item])

        new_path = zsync.rename_linked_attachment_file(zot, "LNK1", old_path, "Linked.pdf", item=item)

        expected_path = os.path.join(self.tmpdir, "Linked.pdf")
        self.assertEqual(new_path, expected_path)
        self.assertTrue(os.path.exists(expected_path))
        self.assertFalse(os.path.exists(old_path))
        self.assertIn(expected_path, zsync.HASH_CACHE)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 1)
        self.assertEqual(item["data"]["title"], "Linked.pdf")
        self.assertEqual(item["data"]["path"], os.path.abspath(expected_path))
        self.assertNotIn("filename", item["data"])
        self.assertEqual(item["version"], 8)
        self.assertEqual(item["data"]["version"], 8)

    def test_http_412_conflict_fetches_once_and_retries_successfully(self):
        att_dir = os.path.join(self.tmpdir, "ATT1")
        os.makedirs(att_dir)
        old_path = os.path.join(att_dir, "Old.pdf")
        with open(old_path, "wb") as fh:
            fh.write(b"%PDF-1.4 conflict")

        item = make_attachment("ATT1", "Old.pdf", version=3)
        zot = CountingZotero([item], fail_412_times=1, server_version_bump_on_412=5)

        new_path = zsync.rename_local_attachment(zot, "ATT1", old_path, "New.pdf", item=item)

        expected_path = os.path.join(att_dir, "New.pdf")
        self.assertEqual(new_path, expected_path)
        self.assertTrue(os.path.exists(expected_path))
        self.assertEqual(zot.item_calls, ["ATT1"])
        self.assertEqual(len(zot.update_calls), 2)
        self.assertEqual(zot.update_calls[0]["version"], 3)
        self.assertEqual(zot.update_calls[1]["version"], 8)
        self.assertEqual(item["version"], 9)
        self.assertEqual(item["data"]["version"], 9)

    def test_persistent_http_412_rolls_back_disk_rename_and_hash_cache(self):
        att_dir = os.path.join(self.tmpdir, "ATT1")
        os.makedirs(att_dir)
        old_path = os.path.join(att_dir, "Old.pdf")
        with open(old_path, "wb") as fh:
            fh.write(b"%PDF-1.4 rollback")
        zsync.HASH_CACHE[old_path] = {"hash": "keepme", "mtime": 2.0, "size": 17}

        item = make_attachment("ATT1", "Old.pdf", version=3)
        zot = CountingZotero([item], fail_always=True)

        result_path = zsync.rename_local_attachment(zot, "ATT1", old_path, "New.pdf", item=item)

        self.assertEqual(result_path, old_path)
        self.assertTrue(os.path.exists(old_path))
        self.assertFalse(os.path.exists(os.path.join(att_dir, "New.pdf")))
        self.assertIn(old_path, zsync.HASH_CACHE)
        self.assertEqual(zsync.HASH_CACHE[old_path]["hash"], "keepme")
        self.assertEqual(zot.item_calls, ["ATT1"])
        self.assertEqual(len(zot.update_calls), 2)

    def test_persistent_http_412_rolls_back_linked_file_and_hash_cache(self):
        old_path = os.path.join(self.tmpdir, "OldLinked.pdf")
        with open(old_path, "wb") as fh:
            fh.write(b"%PDF-1.4 linked rollback")
        zsync.HASH_CACHE[old_path] = {"hash": "keep-linked", "mtime": 2.0, "size": 24}

        item = make_attachment(
            "LNK1", "OldLinked.pdf", link_mode="linked_file", path=old_path, version=3
        )
        zot = CountingZotero([item], fail_always=True)

        result_path = zsync.rename_linked_attachment_file(zot, "LNK1", old_path, "NewLinked.pdf", item=item)

        self.assertEqual(result_path, old_path)
        self.assertTrue(os.path.exists(old_path))
        self.assertFalse(os.path.exists(os.path.join(self.tmpdir, "NewLinked.pdf")))
        self.assertIn(old_path, zsync.HASH_CACHE)
        self.assertEqual(zsync.HASH_CACHE[old_path]["hash"], "keep-linked")
        self.assertEqual(zot.item_calls, ["LNK1"])
        self.assertEqual(len(zot.update_calls), 2)

    def test_rename_local_attachment_same_name_updates_metadata_without_disk_or_cache_changes(self):
        att_dir = os.path.join(self.tmpdir, "ATT1")
        os.makedirs(att_dir)
        file_path = os.path.join(att_dir, "Doc.pdf")
        with open(file_path, "wb") as fh:
            fh.write(b"%PDF-1.4 same-name local")
        cache_entry = {"hash": "same-local", "mtime": 1.0, "size": 24}
        zsync.HASH_CACHE[file_path] = dict(cache_entry)

        item = make_attachment("ATT1", "Old Title.pdf", version=3)
        zot = CountingZotero([item])

        with patch.object(os, "rename", side_effect=AssertionError("os.rename must not be called")), \
                patch.object(zsync, "rename_cache_entry", side_effect=AssertionError("rename_cache_entry must not be called")), \
                patch.object(zsync, "update_zotero_attachment_filename", wraps=zsync.update_zotero_attachment_filename) as mock_update:
            result = zsync.rename_local_attachment(zot, "ATT1", file_path, "Doc.pdf", item=item)

        self.assertEqual(result, file_path)
        self.assertEqual(zsync.HASH_CACHE, {file_path: cache_entry})
        mock_update.assert_called_once_with(zot, "ATT1", "Doc.pdf", item)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 1)
        self.assertEqual(item["data"]["filename"], "Doc.pdf")
        self.assertEqual(item["data"]["title"], "Doc.pdf")
        self.assertEqual(item["data"]["path"], "storage:Doc.pdf")

    def test_rename_linked_attachment_file_same_name_updates_metadata_with_linked_path(self):
        file_path = os.path.join(self.tmpdir, "Linked.pdf")
        with open(file_path, "wb") as fh:
            fh.write(b"%PDF-1.4 same-name linked")
        cache_entry = {"hash": "same-linked", "mtime": 1.0, "size": 25}
        zsync.HASH_CACHE[file_path] = dict(cache_entry)

        item = make_attachment(
            "LNK1",
            "Old Linked.pdf",
            link_mode="linked_file",
            path=os.path.join(self.tmpdir, "Old Linked.pdf"),
            version=5,
        )
        zot = CountingZotero([item])

        with patch.object(os, "rename", side_effect=AssertionError("os.rename must not be called")), \
                patch.object(zsync, "rename_cache_entry", side_effect=AssertionError("rename_cache_entry must not be called")), \
                patch.object(zsync, "update_zotero_attachment_filename", wraps=zsync.update_zotero_attachment_filename) as mock_update:
            result = zsync.rename_linked_attachment_file(zot, "LNK1", file_path, "Linked.pdf", item=item)

        self.assertEqual(result, file_path)
        self.assertEqual(zsync.HASH_CACHE, {file_path: cache_entry})
        mock_update.assert_called_once_with(zot, "LNK1", "Linked.pdf", item, linked_path=file_path)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 1)
        self.assertEqual(item["data"]["title"], "Linked.pdf")
        self.assertEqual(item["data"]["path"], os.path.abspath(file_path))
        self.assertNotIn("filename", item["data"])

    def test_batch_50_normalize_standalone_attachment_names_uses_50_patch_and_0_get(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        attachments = []
        for idx in range(50):
            key = f"ST{idx:03d}"
            att_dir = os.path.join(local_dir, key)
            os.makedirs(att_dir)
            old_name = f"Cópia de Paper {idx:02d}.pdf"
            with open(os.path.join(att_dir, old_name), "wb") as fh:
                fh.write(f"%PDF-1.4 {idx}".encode())
            attachments.append(make_attachment(key, old_name, version=1))

        zot = CountingZotero(attachments)
        stats = {}
        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir):
            changed = zsync.normalize_standalone_attachment_names(zot, attachments, stats)

        self.assertTrue(changed)
        self.assertEqual(stats["normalized_standalone_attachments"], 50)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 50)

    def test_batch_50_enforce_attachment_metadata_filenames_uses_50_patch_and_0_get(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        attachments = []
        parents = {}
        for idx in range(50):
            key = f"MT{idx:03d}"
            pkey = f"PAR{idx:03d}"
            att_dir = os.path.join(local_dir, key)
            os.makedirs(att_dir)
            old_name = f"raw_{idx:02d}.pdf"
            parents[pkey] = {
                "key": pkey,
                "data": {
                    "key": pkey,
                    "itemType": "journalArticle",
                    "title": f"Study {idx:02d}",
                    "creators": [{"creatorType": "author", "lastName": "Silva"}],
                    "date": "2024",
                },
            }
            # Mix local-rename (40 items) and local-already-renamed metadata-only update (10 items)
            if idx < 40:
                disk_name = old_name
            else:
                disk_name = f"Study {idx:02d} - Silva 2024.pdf"
            with open(os.path.join(att_dir, disk_name), "wb") as fh:
                fh.write(f"%PDF-1.4 {idx}".encode())
            attachments.append(make_attachment(key, old_name, parent=pkey, version=1))

        zot = CountingZotero(attachments)
        stats = {"renamed_local": 0}
        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir):
            changed = zsync.enforce_attachment_metadata_filenames(zot, attachments, parents, stats)

        self.assertTrue(changed)
        self.assertEqual(stats["canonical_attachment_names"], 50)
        self.assertEqual(stats["renamed_local"], 40)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 50)

    def test_batch_50_materialize_zotero_attachments_to_drive_uses_50_patch_and_0_get(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        drive_dir = os.path.join(self.tmpdir, "drive")
        os.makedirs(drive_dir)

        attachments = []
        key_to_path = {}
        drive_hash_index = {}
        drive_name_index = {}
        drive_aggressive_index = {}

        for idx in range(50):
            key = f"MZ{idx:03d}"
            att_dir = os.path.join(local_dir, key)
            os.makedirs(att_dir)
            zotero_copy_name = f"Cópia de Article {idx:02d}.pdf"
            drive_clean_name = f"Article {idx:02d}.pdf"
            content = f"%PDF-1.4 unique-content-{idx:03d}".encode()

            local_path = os.path.join(att_dir, zotero_copy_name)
            drive_path = os.path.join(drive_dir, drive_clean_name)
            with open(local_path, "wb") as fh:
                fh.write(content)
            with open(drive_path, "wb") as fh:
                fh.write(content)

            file_hash = hashlib.sha256(content).hexdigest()
            key_to_path[key] = local_path
            drive_hash_index[file_hash] = [{
                "path": drive_path,
                "filename": drive_clean_name,
                "mtime": os.path.getmtime(drive_path),
            }]
            drive_name_index[zsync.normalize_filename(drive_clean_name)] = drive_path
            drive_aggressive_index[zsync.normalize_aggressive(drive_clean_name)] = drive_path
            attachments.append(make_attachment(key, zotero_copy_name, version=1))

        zot = CountingZotero(attachments)
        stats = {
            "renamed_local": 0,
            "canonical_attachment_names": 0,
            "errors": 0,
            "mtime_ties": 0,
            "materialized_from_zotero": 0,
            "downloaded_from_zotero": 0,
        }
        tie_conflicts = []

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir):
            zsync.materialize_zotero_attachments_to_drive(
                zot=zot,
                attachments=attachments,
                key_to_path=key_to_path,
                drive_hash_index=drive_hash_index,
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                stats=stats,
                tie_conflicts=tie_conflicts,
                parent_items_by_key={},
                collection_by_key={},
                drive_path_index={},
                drive_path_aggressive_index={},
            )

        self.assertEqual(stats["renamed_local"], 50)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 50)

    def _new_materialize_stats(self) -> dict:
        return {
            "renamed_local": 0,
            "renamed_webdav": 0,
            "removed_drive_duplicates": 0,
            "canonical_attachment_names": 0,
            "errors": 0,
            "mtime_ties": 0,
            "materialized_drive": 0,
            "downloaded_zotero": 0,
            "local_copies": 0,
        }

    def test_materialize_metadata_filename_consolidates_zotero_local_and_drive(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        drive_dir = os.path.join(self.tmpdir, "drive")
        os.makedirs(drive_dir)

        key = "MD001"
        parent_key = "PMD01"
        att_dir = os.path.join(local_dir, key)
        os.makedirs(att_dir)

        old_local_name = "raw_upload.pdf"
        old_drive_name = "drive_variant.pdf"
        canonical_name = "Study 01 - Silva 2024.pdf"
        content = b"%PDF-1.4 metadata-consolidation"

        local_path = os.path.join(att_dir, canonical_name)
        drive_path = os.path.join(drive_dir, old_drive_name)
        with open(local_path, "wb") as fh:
            fh.write(content)
        with open(drive_path, "wb") as fh:
            fh.write(content)

        # Second item exercises local file rename + key_to_path update when filename matches but title & disk name differ
        key_local = "MD002"
        parent_key_local = "PMD02"
        att_dir_local = os.path.join(local_dir, key_local)
        os.makedirs(att_dir_local)
        canonical_name_2 = "Study 02 - Silva 2024.pdf"
        old_drive_name_2 = "drive_variant_2.pdf"
        content_2 = b"%PDF-1.4 metadata-local-rename"
        local_path_2 = os.path.join(att_dir_local, "disk_old_2.pdf")
        drive_path_2 = os.path.join(drive_dir, old_drive_name_2)
        with open(local_path_2, "wb") as fh:
            fh.write(content_2)
        with open(drive_path_2, "wb") as fh:
            fh.write(content_2)

        file_hash = hashlib.sha256(content).hexdigest()
        file_hash_2 = hashlib.sha256(content_2).hexdigest()
        drive_entry = {
            "path": drive_path,
            "filename": old_drive_name,
            "mtime": os.path.getmtime(drive_path),
        }
        drive_entry_2 = {
            "path": drive_path_2,
            "filename": old_drive_name_2,
            "mtime": os.path.getmtime(drive_path_2),
        }
        drive_hash_index = {
            file_hash: [drive_entry],
            file_hash_2: [drive_entry_2],
        }
        drive_name_index = {
            zsync.normalize_filename(old_drive_name): drive_path,
            zsync.normalize_filename(old_drive_name_2): drive_path_2,
        }
        drive_aggressive_index = {
            zsync.normalize_aggressive(old_drive_name): drive_path,
            zsync.normalize_aggressive(old_drive_name_2): drive_path_2,
        }
        key_to_path = {key: local_path, key_local: local_path_2}

        parents = {
            parent_key: {
                "key": parent_key,
                "data": {
                    "key": parent_key,
                    "itemType": "journalArticle",
                    "title": "Study 01",
                    "creators": [{"creatorType": "author", "lastName": "Silva"}],
                    "date": "2024",
                },
            },
            parent_key_local: {
                "key": parent_key_local,
                "data": {
                    "key": parent_key_local,
                    "itemType": "journalArticle",
                    "title": "Study 02",
                    "creators": [{"creatorType": "author", "lastName": "Silva"}],
                    "date": "2024",
                },
            },
        }
        att_local = make_attachment(key_local, canonical_name_2, parent=parent_key_local, version=1)
        att_local["data"]["title"] = "Old Attachment Title"
        attachments = [
            make_attachment(key, old_local_name, parent=parent_key, version=1),
            att_local,
        ]
        zot = CountingZotero(attachments)
        stats = self._new_materialize_stats()

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir), \
                self.assertLogs(level="INFO") as cm:
            zsync.materialize_zotero_attachments_to_drive(
                zot=zot,
                attachments=attachments,
                parent_items_by_key=parents,
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index={},
                drive_path_aggressive_index={},
                drive_hash_index=drive_hash_index,
                key_to_path=key_to_path,
                stats=stats,
                tie_conflicts=[],
            )

        expected_drive = os.path.join(drive_dir, canonical_name)
        expected_local_2 = os.path.join(att_dir_local, canonical_name_2)
        expected_drive_2 = os.path.join(drive_dir, canonical_name_2)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 2)
        self.assertEqual(stats["canonical_attachment_names"], 1)
        self.assertEqual(stats["renamed_local"], 1)
        self.assertEqual(stats["renamed_webdav"], 2)
        self.assertEqual(key_to_path[key], local_path)
        self.assertEqual(key_to_path[key_local], expected_local_2)
        self.assertTrue(os.path.exists(expected_local_2))
        self.assertTrue(os.path.exists(expected_drive))
        self.assertTrue(os.path.exists(expected_drive_2))
        self.assertEqual(drive_entry["path"], expected_drive)
        self.assertEqual(drive_entry["filename"], canonical_name)
        self.assertEqual(drive_entry["mtime"], os.path.getmtime(expected_drive))
        self.assertEqual(drive_name_index[zsync.normalize_filename(canonical_name)], expected_drive)
        self.assertEqual(drive_aggressive_index[zsync.normalize_aggressive(canonical_name)], expected_drive)
        self.assertEqual(drive_entry_2["path"], expected_drive_2)
        self.assertEqual(drive_name_index[zsync.normalize_filename(canonical_name_2)], expected_drive_2)
        self.assertEqual(drive_aggressive_index[zsync.normalize_aggressive(canonical_name_2)], expected_drive_2)
        self.assertTrue(
            any(
                f"[ZOT->DRIVE] Drive consolidado pelo nome canônico de metadados: '{canonical_name}'." in msg
                for msg in cm.output
            )
        )

    def test_materialize_protected_drive_name_preserves_drive_and_renames_zotero_and_local(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        drive_dir = os.path.join(self.tmpdir, "drive")
        os.makedirs(drive_dir)

        protected_key = "PR001"
        protected_parent_key = "PPR01"
        shared_key = "SH001"
        shared_local_key = "SH002"
        os.makedirs(os.path.join(local_dir, shared_key))
        os.makedirs(os.path.join(local_dir, shared_local_key))

        protected_name = "Canonical Paper - Costa 2025.pdf"
        shared_old_name = "shared_alias.pdf"
        content = b"%PDF-1.4 shared-protected-content"

        local_path = os.path.join(local_dir, shared_key, protected_name)
        local_path_2 = os.path.join(local_dir, shared_local_key, "shared_disk_old.pdf")
        drive_path = os.path.join(drive_dir, protected_name)
        with open(local_path, "wb") as fh:
            fh.write(content)
        with open(local_path_2, "wb") as fh:
            fh.write(content)
        with open(drive_path, "wb") as fh:
            fh.write(content)

        file_hash = hashlib.sha256(content).hexdigest()
        orig_mtime = os.path.getmtime(drive_path)
        drive_entry = {
            "path": drive_path,
            "filename": protected_name,
            "mtime": orig_mtime,
        }
        drive_hash_index = {file_hash: [drive_entry]}
        drive_name_index = {zsync.normalize_filename(protected_name): drive_path}
        drive_aggressive_index = {zsync.normalize_aggressive(protected_name): drive_path}
        drive_path_index = {zsync.normalize_relative_path_key(protected_name): drive_path}
        key_to_path = {shared_key: local_path, shared_local_key: local_path_2}

        parents = {
            protected_parent_key: {
                "key": protected_parent_key,
                "data": {
                    "key": protected_parent_key,
                    "itemType": "journalArticle",
                    "title": "Canonical Paper",
                    "creators": [{"creatorType": "author", "lastName": "Costa"}],
                    "date": "2025",
                },
            }
        }
        shared_local_att = make_attachment(shared_local_key, "shared_local_other.pdf", version=1)
        attachments = [
            make_attachment(protected_key, protected_name, parent=protected_parent_key, version=1),
            make_attachment(shared_key, shared_old_name, version=1),
            shared_local_att,
        ]
        # Give shared_local_att the protected_name in filename with a different title so local rename commits cleanly
        shared_local_att["data"]["filename"] = protected_name
        shared_local_att["data"]["title"] = "Legacy Shared Title"
        shared_local_att["data"]["collections"] = ["COL_SHARED"]
        collections = {"COL_SHARED": {"key": "COL_SHARED", "relative_path": "SharedCol"}}

        zot = CountingZotero(attachments)
        stats = self._new_materialize_stats()

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir), \
                self.assertLogs(level="INFO") as cm:
            zsync.materialize_zotero_attachments_to_drive(
                zot=zot,
                attachments=attachments,
                parent_items_by_key=parents,
                collection_by_key=collections,
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index=drive_path_index,
                drive_path_aggressive_index={},
                drive_hash_index=drive_hash_index,
                key_to_path=key_to_path,
                stats=stats,
                tie_conflicts=[],
            )

        expected_local_2 = os.path.join(local_dir, shared_local_key, protected_name)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 2)
        self.assertEqual(stats["canonical_attachment_names"], 1)
        self.assertEqual(stats["renamed_local"], 1)
        self.assertEqual(stats["renamed_webdav"], 0)
        self.assertEqual(key_to_path[shared_key], local_path)
        self.assertEqual(key_to_path[shared_local_key], expected_local_2)
        self.assertTrue(os.path.exists(expected_local_2))
        self.assertEqual(drive_entry["path"], drive_path)
        self.assertEqual(drive_entry["filename"], protected_name)
        self.assertEqual(drive_entry["mtime"], orig_mtime)
        self.assertEqual(drive_name_index[zsync.normalize_filename(protected_name)], drive_path)
        self.assertEqual(drive_aggressive_index[zsync.normalize_aggressive(protected_name)], drive_path)
        self.assertTrue(
            any(
                f"[ZOT->DRIVE] Nome protegido por metadados de outro anexo preservado para hash compartilhado: '{protected_name}'."
                in msg
                for msg in cm.output
            )
        )

    def test_materialize_non_copy_filename_renames_drive_and_updates_indexes(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        drive_dir = os.path.join(self.tmpdir, "drive")
        os.makedirs(drive_dir)

        key = "NC001"
        att_dir = os.path.join(local_dir, key)
        os.makedirs(att_dir)

        zotero_clean_name = "Clean Article.pdf"
        drive_copy_name = "Cópia de Clean Article.pdf"
        content = b"%PDF-1.4 non-copy-preference"

        local_path = os.path.join(att_dir, zotero_clean_name)
        drive_path = os.path.join(drive_dir, drive_copy_name)
        with open(local_path, "wb") as fh:
            fh.write(content)
        with open(drive_path, "wb") as fh:
            fh.write(content)

        file_hash = hashlib.sha256(content).hexdigest()
        drive_entry = {
            "path": drive_path,
            "filename": drive_copy_name,
            "mtime": os.path.getmtime(drive_path),
        }
        drive_hash_index = {file_hash: [drive_entry]}
        drive_name_index = {zsync.normalize_filename(drive_copy_name): drive_path}
        drive_aggressive_index = {zsync.normalize_aggressive(drive_copy_name): drive_path}
        key_to_path = {key: local_path}
        attachments = [make_attachment(key, zotero_clean_name, version=1)]
        zot = CountingZotero(attachments)
        stats = self._new_materialize_stats()

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir), \
                self.assertLogs(level="INFO") as cm:
            zsync.materialize_zotero_attachments_to_drive(
                zot=zot,
                attachments=attachments,
                parent_items_by_key={},
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index={},
                drive_path_aggressive_index={},
                drive_hash_index=drive_hash_index,
                key_to_path=key_to_path,
                stats=stats,
                tie_conflicts=[],
            )

        expected_drive = os.path.join(drive_dir, zotero_clean_name)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 0)
        self.assertEqual(stats["canonical_attachment_names"], 0)
        self.assertEqual(stats["renamed_local"], 0)
        self.assertEqual(stats["renamed_webdav"], 1)
        self.assertEqual(key_to_path[key], local_path)
        self.assertTrue(os.path.exists(expected_drive))
        self.assertEqual(drive_entry["path"], expected_drive)
        self.assertEqual(drive_entry["filename"], zotero_clean_name)
        self.assertEqual(drive_entry["mtime"], os.path.getmtime(expected_drive))
        self.assertEqual(drive_name_index[zsync.normalize_filename(zotero_clean_name)], expected_drive)
        self.assertEqual(drive_aggressive_index[zsync.normalize_aggressive(zotero_clean_name)], expected_drive)
        self.assertTrue(
            any(
                f"[ZOT->DRIVE] Nome de cópia no drive consolidado pelo canônico Zotero: '{zotero_clean_name}'."
                in msg
                for msg in cm.output
            )
        )

    def test_materialize_newer_zotero_mtime_renames_drive_and_updates_indexes(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        drive_dir = os.path.join(self.tmpdir, "drive")
        os.makedirs(drive_dir)

        key = "MT001"
        att_dir = os.path.join(local_dir, key)
        os.makedirs(att_dir)

        zotero_name = "Newer Zotero Name.pdf"
        drive_name = "Older Drive Name.pdf"
        content = b"%PDF-1.4 newer-zotero-mtime"

        local_path = os.path.join(att_dir, zotero_name)
        drive_path = os.path.join(drive_dir, drive_name)
        with open(local_path, "wb") as fh:
            fh.write(content)
        with open(drive_path, "wb") as fh:
            fh.write(content)

        older_mtime = 1_700_000_000.0
        os.utime(drive_path, (older_mtime, older_mtime))

        file_hash = hashlib.sha256(content).hexdigest()
        drive_entry = {
            "path": drive_path,
            "filename": drive_name,
            "mtime": older_mtime,
        }
        drive_hash_index = {file_hash: [drive_entry]}
        drive_name_index = {zsync.normalize_filename(drive_name): drive_path}
        drive_aggressive_index = {zsync.normalize_aggressive(drive_name): drive_path}
        key_to_path = {key: local_path}
        attachments = [
            make_attachment(key, zotero_name, version=1, date_modified="2026-06-01T12:00:00Z")
        ]
        zot = CountingZotero(attachments)
        stats = self._new_materialize_stats()

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir), \
                self.assertLogs(level="INFO") as cm:
            zsync.materialize_zotero_attachments_to_drive(
                zot=zot,
                attachments=attachments,
                parent_items_by_key={},
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index={},
                drive_path_aggressive_index={},
                drive_hash_index=drive_hash_index,
                key_to_path=key_to_path,
                stats=stats,
                tie_conflicts=[],
            )

        expected_drive = os.path.join(drive_dir, zotero_name)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_calls), 0)
        self.assertEqual(stats["canonical_attachment_names"], 0)
        self.assertEqual(stats["renamed_local"], 0)
        self.assertEqual(stats["renamed_webdav"], 1)
        self.assertEqual(key_to_path[key], local_path)
        self.assertTrue(os.path.exists(expected_drive))
        self.assertEqual(drive_entry["path"], expected_drive)
        self.assertEqual(drive_entry["filename"], zotero_name)
        self.assertEqual(drive_entry["mtime"], os.path.getmtime(expected_drive))
        self.assertEqual(drive_name_index[zsync.normalize_filename(zotero_name)], expected_drive)
        self.assertEqual(drive_aggressive_index[zsync.normalize_aggressive(zotero_name)], expected_drive)
        self.assertTrue(
            any(
                f"[ZOT->DRIVE] Drive renomeado pelo Zotero mais recente: '{zotero_name}'." in msg
                for msg in cm.output
            )
        )

    def test_materialize_helpers_preserve_state_on_noop_and_failed_updates(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        drive_dir = os.path.join(self.tmpdir, "drive")
        os.makedirs(drive_dir)

        key = "ED001"
        parent_key = "PED01"
        att_dir = os.path.join(local_dir, key)
        os.makedirs(att_dir)

        old_local_name = "raw_edge.pdf"
        old_drive_name = "drive_edge.pdf"
        canonical_name = "Edge Study - Lima 2024.pdf"
        content = b"%PDF-1.4 edge-case-content"

        local_path = os.path.join(att_dir, old_local_name)
        drive_path = os.path.join(drive_dir, old_drive_name)
        with open(local_path, "wb") as fh:
            fh.write(content)
        with open(drive_path, "wb") as fh:
            fh.write(content)

        file_hash = hashlib.sha256(content).hexdigest()
        orig_mtime = os.path.getmtime(drive_path)
        drive_entry = {
            "path": drive_path,
            "filename": old_drive_name,
            "mtime": orig_mtime,
        }
        drive_hash_index = {file_hash: [drive_entry]}
        drive_name_index = {zsync.normalize_filename(old_drive_name): drive_path}
        drive_aggressive_index = {zsync.normalize_aggressive(old_drive_name): drive_path}
        key_to_path = {key: local_path}

        parents = {
            parent_key: {
                "key": parent_key,
                "data": {
                    "key": parent_key,
                    "itemType": "journalArticle",
                    "title": "Edge Study",
                    "creators": [{"creatorType": "author", "lastName": "Lima"}],
                    "date": "2024",
                },
            }
        }
        attachments = [make_attachment(key, old_local_name, parent=parent_key, version=1)]
        zot = CountingZotero(attachments)
        stats = self._new_materialize_stats()

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir), \
                patch.object(zsync, "update_zotero_attachment_filename", return_value=False), \
                patch.object(zsync, "rename_local_attachment", side_effect=lambda _z, _k, p, _t, item=None: p), \
                patch.object(zsync, "enforce_drive_canonical_name", side_effect=lambda p, _t, _h, _s: p):
            zsync.materialize_zotero_attachments_to_drive(
                zot=zot,
                attachments=attachments,
                parent_items_by_key=parents,
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index={},
                drive_path_aggressive_index={},
                drive_hash_index=drive_hash_index,
                key_to_path=key_to_path,
                stats=stats,
                tie_conflicts=[],
            )

        self.assertEqual(stats["canonical_attachment_names"], 0)
        self.assertEqual(stats["renamed_local"], 0)
        self.assertEqual(stats["renamed_webdav"], 0)
        self.assertEqual(key_to_path[key], local_path)
        self.assertEqual(drive_entry, {"path": drive_path, "filename": old_drive_name, "mtime": orig_mtime})
        self.assertNotIn(zsync.normalize_filename(canonical_name), drive_name_index)
        self.assertNotIn(zsync.normalize_aggressive(canonical_name), drive_aggressive_index)

        # When Zotero and local already match canonical_name, _shallow_copy_attachment_item is skipped
        key2 = "ED002"
        att_dir2 = os.path.join(local_dir, key2)
        os.makedirs(att_dir2)
        local_path2 = os.path.join(att_dir2, canonical_name)
        with open(local_path2, "wb") as fh:
            fh.write(content)
        key_to_path2 = {key2: local_path2}
        attachments2 = [make_attachment(key2, canonical_name, parent=parent_key, version=1)]
        zot2 = CountingZotero(attachments2)
        stats2 = self._new_materialize_stats()

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir), \
                patch.object(zsync, "_shallow_copy_attachment_item") as mock_copy:
            zsync.materialize_zotero_attachments_to_drive(
                zot=zot2,
                attachments=attachments2,
                parent_items_by_key=parents,
                collection_by_key={},
                drive_name_index=drive_name_index,
                drive_aggressive_index=drive_aggressive_index,
                drive_path_index={},
                drive_path_aggressive_index={},
                drive_hash_index=drive_hash_index,
                key_to_path=key_to_path2,
                stats=stats2,
                tie_conflicts=[],
            )

        mock_copy.assert_not_called()
        self.assertEqual(len(zot2.item_calls), 0)
        self.assertEqual(len(zot2.update_calls), 0)
        self.assertEqual(stats2["canonical_attachment_names"], 0)
        self.assertEqual(stats2["renamed_local"], 0)
        self.assertEqual(stats2["renamed_webdav"], 1)
        expected_drive = os.path.join(drive_dir, canonical_name)
        self.assertEqual(drive_entry["path"], expected_drive)
        self.assertEqual(drive_name_index[zsync.normalize_filename(canonical_name)], expected_drive)
        self.assertEqual(drive_aggressive_index[zsync.normalize_aggressive(canonical_name)], expected_drive)


if __name__ == "__main__":
    unittest.main()
