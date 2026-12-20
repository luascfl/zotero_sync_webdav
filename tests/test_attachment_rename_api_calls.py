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
                fh.write(f"%PDF-1.4 {idx}".encode("utf-8"))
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
                fh.write(f"%PDF-1.4 {idx}".encode("utf-8"))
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
            content = f"%PDF-1.4 unique-content-{idx:03d}".encode("utf-8")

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


if __name__ == "__main__":
    unittest.main()
