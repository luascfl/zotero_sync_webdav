"""Regression tests for 50-object batched Zotero writes across all six sync/repair passes."""
import copy
import os
import shutil
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from pyzotero import zotero_errors

import zotero_sync_webdav as zsync


class BatchCountingZotero:
    """Test double implementing Zotero API v3 single and 50-object batch writes."""

    def __init__(
        self,
        items: list[dict] | None = None,
        *,
        conflict_keys_once: set[str] | None = None,
        reject_keys: set[str] | None = None,
        server_version_bump: int = 5,
    ):
        self.items_by_key = {
            (it.get("key") or it["data"]["key"]): copy.deepcopy(it)
            for it in (items or [])
        }
        self.conflict_keys_once = set(conflict_keys_once or ())
        self.reject_keys = set(reject_keys or ())
        self.server_version_bump = server_version_bump

        self.item_calls: list[str] = []
        self.update_item_calls: list[dict] = []
        self.update_items_calls: list[list[dict]] = []
        self.create_collection_calls: list[list[dict]] = []
        self.next_collection_id = 0
        self.request = None

    def item(self, key: str) -> dict:
        self.item_calls.append(key)
        return copy.deepcopy(self.items_by_key[key])

    def update_item(self, payload: dict, last_modified=None) -> bool:
        bad = set(payload) & zsync.ZOTERO_READONLY_UPDATE_FIELDS
        if bad:
            raise ValueError(f"Invalid keys present: {', '.join(sorted(bad))}")
        self.update_item_calls.append(copy.deepcopy(payload))
        key = payload["key"]

        if key in self.reject_keys:
            raise RuntimeError(f"Rejected item {key}")

        if key in self.conflict_keys_once:
            self.conflict_keys_once.remove(key)
            stored = self.items_by_key[key]
            bumped = int(stored["data"].get("version", 1)) + self.server_version_bump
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
        self.request = types.SimpleNamespace(
            headers={"Last-Modified-Version": str(new_ver)},
            json=lambda: {},
        )
        return True

    def update_items(self, payloads: list[dict], last_modified=None) -> bool:
        if len(payloads) > 50:
            raise AssertionError(f"Exceeded Zotero 50-object batch limit: {len(payloads)}")
        for payload in payloads:
            bad = set(payload) & zsync.ZOTERO_READONLY_UPDATE_FIELDS
            if bad:
                raise ValueError(f"Invalid keys present: {', '.join(sorted(bad))}")

        self.update_items_calls.append(copy.deepcopy(payloads))
        successful = {}
        unchanged = {}
        failed = {}
        max_ver = 1

        for idx, payload in enumerate(payloads):
            idx_str = str(idx)
            key = payload["key"]

            if key in self.reject_keys:
                failed[idx_str] = {"code": 400, "message": f"Invalid update for {key}"}
                continue

            if key in self.conflict_keys_once:
                self.conflict_keys_once.remove(key)
                stored = self.items_by_key[key]
                bumped = int(stored["data"].get("version", 1)) + self.server_version_bump
                stored["version"] = bumped
                stored["data"]["version"] = bumped
                failed[idx_str] = {
                    "code": 412,
                    "message": "Item has been modified since specified version",
                }
                continue

            stored = self.items_by_key.get(key)
            if stored is not None:
                server_ver = int(stored["data"].get("version", 1))
                sent_ver = int(payload.get("version", 0))
                if sent_ver != server_ver:
                    failed[idx_str] = {
                        "code": 412,
                        "message": f"Item has been modified since specified version (sent {sent_ver}, server {server_ver})",
                    }
                    continue
                new_ver = server_ver + 1
            else:
                new_ver = int(payload.get("version", 1)) + 1

            updated_data = copy.deepcopy(payload)
            updated_data["version"] = new_ver
            item_obj = {"key": key, "version": new_ver, "data": updated_data}
            self.items_by_key[key] = item_obj
            successful[idx_str] = copy.deepcopy(item_obj)
            max_ver = max(max_ver, new_ver)

        response_body = {
            "successful": successful,
            "unchanged": unchanged,
            "failed": failed,
        }
        self.request = types.SimpleNamespace(
            headers={"Last-Modified-Version": str(max_ver)},
            json=lambda body=response_body: copy.deepcopy(body),
        )
        return True

    def create_collection(self, payloads: list[dict], last_modified=None) -> dict:
        if len(payloads) > 50:
            raise AssertionError(f"Exceeded Zotero 50-object batch limit: {len(payloads)}")
        self.create_collection_calls.append(copy.deepcopy(payloads))
        successful = {}
        for idx, entry in enumerate(payloads):
            self.next_collection_id += 1
            key = f"COL{self.next_collection_id:04d}"
            successful[str(idx)] = {
                "key": key,
                "version": 1,
                "data": {
                    "key": key,
                    "version": 1,
                    "name": entry["name"],
                    "parentCollection": entry.get("parentCollection") or False,
                },
            }
        return {"successful": successful, "unchanged": {}, "failed": {}}


def _make_attachment(
    key: str,
    filename: str,
    *,
    link_mode: str = "imported_file",
    path: str | None = None,
    parent: str | None = None,
    version: int = 3,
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
    }
    if link_mode == "linked_file":
        data["path"] = path or f"/tmp/{filename}"
    else:
        data["filename"] = filename
        data["path"] = path or f"storage:{filename}"
    if parent:
        data["parentItem"] = parent
    return {"key": key, "version": version, "data": data}


class ZoteroBatchWriteRegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)
        self.orig_local_copy_dir = zsync.LOCAL_COPY_DIR
        self.orig_target_folder = zsync.TARGET_FOLDER
        self.orig_hash_cache = dict(zsync.HASH_CACHE)
        zsync.LOCAL_COPY_DIR = self.tmpdir
        zsync.TARGET_FOLDER = self.tmpdir
        zsync.HASH_CACHE.clear()
        self.addCleanup(self._restore_globals)

    def _restore_globals(self):
        zsync.LOCAL_COPY_DIR = self.orig_local_copy_dir
        zsync.TARGET_FOLDER = self.orig_target_folder
        zsync.HASH_CACHE.clear()
        zsync.HASH_CACHE.update(self.orig_hash_cache)

    def test_repair_institutional_parent_titles_batches_50_updates_into_1_post(self):
        parents = {}
        attachments = []
        for idx in range(50):
            pkey = f"PAR{idx:03d}"
            akey = f"ATT{idx:03d}"
            parents[pkey] = {
                "key": pkey,
                "version": 10,
                "data": {
                    "key": pkey,
                    "version": 10,
                    "itemType": "journalArticle",
                    "title": "UNIVERSIDADE DO ESTADO DA BAHIA - UNEB",
                    "libraryCatalog": "Zotero",
                },
            }
            attachments.append(
                _make_attachment(
                    akey,
                    f"Estudo Clínico Detalhado {idx:02d} - Silva 2024.pdf",
                    parent=pkey,
                    version=1,
                )
            )

        zot = BatchCountingZotero(list(parents.values()))
        stats = {}
        applied = zsync.repair_institutional_parent_titles(
            zot,
            attachments,
            parents,
            stats,
            apply=True,
            include_pdf_fallback=False,
        )

        self.assertEqual(len(applied), 50)
        self.assertEqual(stats["repaired_institutional_titles"], 50)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(len(zot.update_items_calls[0]), 50)
        self.assertEqual(len(zot.update_item_calls), 0)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(parents["PAR000"]["data"]["title"], "Estudo Clínico Detalhado 00 - Silva 2024")
        self.assertEqual(parents["PAR049"]["data"]["version"], 11)

    def test_clear_stale_review_duplicate_tags_batches_50_updates_into_1_post(self):
        items = []
        for idx in range(50):
            key = f"BK{idx:03d}"
            items.append(
                {
                    "key": key,
                    "version": 4,
                    "data": {
                        "key": key,
                        "version": 4,
                        "itemType": "book",
                        "title": f"Introdução à Psicologia Clínica Volume {idx:02d}",
                        "tags": [
                            {"tag": zsync.REVIEW_DUPLICATE_TAG},
                            {"tag": "manter"},
                        ],
                    },
                }
            )

        parent_index = zsync.build_bibliographic_parent_index(items)
        zot = BatchCountingZotero(items)
        stats = {"current_review_duplicate_keys": set(), "review_tags_removed": 0}

        zsync.clear_stale_review_duplicate_tags(zot, parent_index, stats, mutate_items=True)

        self.assertEqual(stats["review_tags_removed"], 50)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(len(zot.update_items_calls[0]), 50)
        self.assertEqual(len(zot.update_item_calls), 0)
        self.assertEqual(len(zot.item_calls), 0)
        for item in items:
            self.assertEqual(item["data"]["tags"], [{"tag": "manter"}])

    def test_normalize_standalone_attachment_names_batches_50_updates_into_1_post(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        attachments = []
        for idx in range(50):
            key = f"ST{idx:03d}"
            att_dir = os.path.join(local_dir, key)
            os.makedirs(att_dir)
            old_name = f"Cópia de Paper {idx:02d}.pdf"
            with open(os.path.join(att_dir, old_name), "wb") as fh:
                fh.write(f"%PDF-1.4 {idx}".encode())
            attachments.append(_make_attachment(key, old_name, version=2))

        zot = BatchCountingZotero(attachments)
        stats = {}
        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir):
            changed = zsync.normalize_standalone_attachment_names(zot, attachments, stats)

        self.assertTrue(changed)
        self.assertEqual(stats["normalized_standalone_attachments"], 50)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(len(zot.update_items_calls[0]), 50)
        self.assertEqual(len(zot.update_item_calls), 0)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertTrue(os.path.exists(os.path.join(local_dir, "ST000", "Paper 00.pdf")))
        self.assertTrue(os.path.exists(os.path.join(local_dir, "ST049", "Paper 49.pdf")))

    def test_enforce_attachment_metadata_filenames_batches_50_updates_into_1_post(self):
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
            disk_name = old_name if idx < 40 else f"Study {idx:02d} - Silva 2024.pdf"
            with open(os.path.join(att_dir, disk_name), "wb") as fh:
                fh.write(f"%PDF-1.4 {idx}".encode())
            attachments.append(_make_attachment(key, old_name, parent=pkey, version=2))

        zot = BatchCountingZotero(attachments)
        stats = {"renamed_local": 0}
        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir):
            changed = zsync.enforce_attachment_metadata_filenames(zot, attachments, parents, stats)

        self.assertTrue(changed)
        self.assertEqual(stats["canonical_attachment_names"], 50)
        self.assertEqual(stats["renamed_local"], 40)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(len(zot.update_items_calls[0]), 50)
        self.assertEqual(len(zot.update_item_calls), 0)
        self.assertEqual(len(zot.item_calls), 0)

    def test_reconcile_drive_collection_paths_batches_50_moved_items_with_0_gets(self):
        drive_dir = Path(self.tmpdir) / "drive"
        local_dir = Path(self.tmpdir) / "local"
        (drive_dir / "B").mkdir(parents=True)
        local_dir.mkdir(parents=True)

        collections = {
            "COLA": {"relative_path": "A", "name": "A"},
            "COLB": {"relative_path": "B", "name": "B"},
        }
        path_to_key = {"a": "COLA", "b": "COLB"}

        parents = {}
        attachments = []
        drive_name_index = {}
        drive_aggressive_index = {}
        key_to_path = {}

        for idx in range(50):
            pkey = f"P{idx:03d}"
            akey = f"A{idx:03d}"
            fname = f"Doc {idx:02d} - Silva 2024.pdf"
            payload_bytes = f"%PDF-1.4 content-{idx:03d}".encode()

            drive_pdf = drive_dir / "B" / fname
            local_pdf = local_dir / f"{akey}.pdf"
            drive_pdf.write_bytes(payload_bytes)
            local_pdf.write_bytes(payload_bytes)

            parents[pkey] = {
                "key": pkey,
                "version": 7,
                "data": {
                    "key": pkey,
                    "version": 7,
                    "itemType": "journalArticle",
                    "title": f"Doc {idx:02d}",
                    "date": "2024",
                    "creators": [{"creatorType": "author", "lastName": "Silva"}],
                    "collections": ["COLA", "UNMANAGED"],
                },
            }
            attachments.append(_make_attachment(akey, fname, parent=pkey, version=1))
            drive_name_index[zsync.normalize_filename(fname)] = str(drive_pdf)
            drive_aggressive_index[zsync.normalize_aggressive(fname)] = str(drive_pdf)
            key_to_path[akey] = str(local_pdf)

        # Also add a trashed item that must be skipped and never sent to Zotero
        trashed_fname = "Trashed - Silva 2024.pdf"
        trashed_drive = drive_dir / "B" / trashed_fname
        trashed_local = local_dir / "ATRS.pdf"
        trashed_drive.write_bytes(b"%PDF-1.4 trashed")
        trashed_local.write_bytes(b"%PDF-1.4 trashed")
        parents["PTRS"] = {
            "key": "PTRS",
            "version": 7,
            "data": {
                "key": "PTRS",
                "version": 7,
                "deleted": 1,
                "itemType": "journalArticle",
                "title": "Trashed",
                "date": "2024",
                "creators": [{"creatorType": "author", "lastName": "Silva"}],
                "collections": ["COLA"],
            },
        }
        attachments.append(_make_attachment("ATRS", trashed_fname, parent="PTRS", version=1))
        drive_name_index[zsync.normalize_filename(trashed_fname)] = str(trashed_drive)
        drive_aggressive_index[zsync.normalize_aggressive(trashed_fname)] = str(trashed_drive)
        key_to_path["ATRS"] = str(trashed_local)

        zot = BatchCountingZotero(list(parents.values()))
        stats = {}
        move_evidence = {}
        with patch.object(zsync, "TARGET_FOLDER", str(drive_dir)):
            zsync.reconcile_drive_collection_paths(
                zot,
                attachments,
                parents,
                collections,
                path_to_key,
                drive_name_index,
                drive_aggressive_index,
                key_to_path,
                stats,
                set(),
                move_evidence=move_evidence,
            )

        self.assertEqual(stats["drive_authoritative_collection_updates"], 50)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(len(zot.update_items_calls[0]), 50)
        self.assertEqual(len(zot.item_calls), 0)
        self.assertEqual(len(zot.update_item_calls), 0)
        self.assertEqual(len(move_evidence[("COLA", "COLB")]), 50)
        self.assertEqual(parents["P000"]["data"]["collections"], ["UNMANAGED", "COLB"])
        self.assertEqual(parents["PTRS"]["data"]["collections"], ["COLA"])

    def test_ensure_drive_content_collections_3_level_tree_5_15_30_emits_3_posts(self):
        drive_root = Path(self.tmpdir) / "tree"
        # 5 depth-0 folders, 15 depth-1 folders (3 per root), 30 depth-2 folders (2 per depth-1)
        for r in range(5):
            for c in range(3):
                for g in range(2):
                    leaf = drive_root / f"Root_{r:02d}" / f"Child_{r:02d}_{c:02d}" / f"Leaf_{r:02d}_{c:02d}_{g:02d}"
                    leaf.mkdir(parents=True)
                    (leaf / "doc.pdf").write_bytes(b"%PDF-1.4")

        zot = BatchCountingZotero()
        collection_by_key = {}
        collection_path_to_key = {}
        stats = {}

        changed = zsync.ensure_drive_content_collections(
            zot,
            str(drive_root),
            collection_by_key,
            collection_path_to_key,
            stats,
        )

        self.assertTrue(changed)
        self.assertEqual(stats["created_zotero_collections_from_drive"], 50)
        self.assertEqual(len(zot.create_collection_calls), 3)
        self.assertEqual([len(batch) for batch in zot.create_collection_calls], [5, 15, 30])

        # Verify parent-child hierarchy integrity across all 3 levels
        root_key = collection_path_to_key["root_00"]
        child_key = collection_path_to_key["root_00/child_00_00"]
        leaf_key = collection_path_to_key["root_00/child_00_00/leaf_00_00_00"]
        self.assertIsNone(collection_by_key[root_key]["parent"])
        self.assertEqual(collection_by_key[child_key]["parent"], root_key)
        self.assertEqual(collection_by_key[leaf_key]["parent"], child_key)

    def test_http_412_conflict_on_one_item_in_50_item_batch_reloads_only_that_key(self):
        items = []
        for idx in range(50):
            key = f"BK{idx:03d}"
            items.append(
                {
                    "key": key,
                    "version": 4,
                    "data": {
                        "key": key,
                        "version": 4,
                        "itemType": "book",
                        "title": f"Fundamentos da Psicologia Social Volume {idx:02d}",
                        "tags": [
                            {"tag": zsync.REVIEW_DUPLICATE_TAG},
                            {"tag": "manter"},
                        ],
                    },
                }
            )

        parent_index = zsync.build_bibliographic_parent_index(items)
        zot = BatchCountingZotero(items, conflict_keys_once={"BK017"})
        stats = {"current_review_duplicate_keys": set(), "review_tags_removed": 0}

        zsync.clear_stale_review_duplicate_tags(zot, parent_index, stats, mutate_items=True)

        self.assertEqual(stats["review_tags_removed"], 50)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(len(zot.update_items_calls[0]), 50)
        self.assertEqual(zot.item_calls, ["BK017"])
        self.assertEqual([call["key"] for call in zot.update_item_calls], ["BK017"])
        self.assertEqual(zot.update_item_calls[0]["version"], 9)
        self.assertEqual(items[17]["data"]["tags"], [{"tag": "manter"}])
        self.assertEqual(items[17]["version"], 10)

    def test_rejection_on_one_local_and_one_linked_attachment_reverts_only_failed_files(self):
        local_dir = os.path.join(self.tmpdir, "storage")
        linked_dir = os.path.join(self.tmpdir, "drive_linked")
        os.makedirs(linked_dir)

        attachments = []
        for idx in range(50):
            key = f"ST{idx:03d}"
            old_name = f"Cópia de Paper {idx:02d}.pdf"
            if idx == 49:
                # Linked file that will be rejected by Zotero
                old_path = os.path.join(linked_dir, old_name)
                with open(old_path, "wb") as fh:
                    fh.write(f"%PDF-1.4 linked-{idx}".encode())
                zsync.HASH_CACHE[old_path] = {"hash": "hash-linked-49", "mtime": 1.0, "size": 17}
                attachments.append(
                    _make_attachment(key, old_name, link_mode="linked_file", path=old_path, version=2)
                )
            else:
                att_dir = os.path.join(local_dir, key)
                os.makedirs(att_dir)
                old_path = os.path.join(att_dir, old_name)
                with open(old_path, "wb") as fh:
                    fh.write(f"%PDF-1.4 local-{idx}".encode())
                zsync.HASH_CACHE[old_path] = {"hash": f"hash-local-{idx}", "mtime": 1.0, "size": 16}
                attachments.append(_make_attachment(key, old_name, version=2))

        zot = BatchCountingZotero(attachments, reject_keys={"ST012", "ST049"})
        stats = {}
        with (
            patch.object(zsync, "LOCAL_COPY_DIR", local_dir),
            patch.object(zsync, "TARGET_FOLDER", linked_dir),
        ):
            changed = zsync.normalize_standalone_attachment_names(zot, attachments, stats)

        self.assertTrue(changed)
        self.assertEqual(stats["normalized_standalone_attachments"], 48)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(len(zot.update_items_calls[0]), 50)

        # Rejected local attachment ST012 must be reverted on disk and in HASH_CACHE
        old_local_12 = os.path.join(local_dir, "ST012", "Cópia de Paper 12.pdf")
        new_local_12 = os.path.join(local_dir, "ST012", "Paper 12.pdf")
        self.assertTrue(os.path.exists(old_local_12))
        self.assertFalse(os.path.exists(new_local_12))
        self.assertIn(old_local_12, zsync.HASH_CACHE)
        self.assertNotIn(new_local_12, zsync.HASH_CACHE)
        self.assertEqual(zsync.HASH_CACHE[old_local_12]["hash"], "hash-local-12")

        # Rejected linked attachment ST049 must be reverted on disk and in HASH_CACHE
        old_linked_49 = os.path.join(linked_dir, "Cópia de Paper 49.pdf")
        new_linked_49 = os.path.join(linked_dir, "Paper 49.pdf")
        self.assertTrue(os.path.exists(old_linked_49))
        self.assertFalse(os.path.exists(new_linked_49))
        self.assertIn(old_linked_49, zsync.HASH_CACHE)
        self.assertNotIn(new_linked_49, zsync.HASH_CACHE)
        self.assertEqual(zsync.HASH_CACHE[old_linked_49]["hash"], "hash-linked-49")

        # Confirmed attachment ST000 must stay renamed on disk and in HASH_CACHE
        old_local_00 = os.path.join(local_dir, "ST000", "Cópia de Paper 00.pdf")
        new_local_00 = os.path.join(local_dir, "ST000", "Paper 00.pdf")
        self.assertFalse(os.path.exists(old_local_00))
        self.assertTrue(os.path.exists(new_local_00))
        self.assertIn(new_local_00, zsync.HASH_CACHE)
        self.assertNotIn(old_local_00, zsync.HASH_CACHE)

    def test_batch_helper_splits_55_items_into_two_chunks_of_50_and_5(self):
        items = [
            {
                "key": f"IT{idx:03d}",
                "version": 1,
                "data": {"key": f"IT{idx:03d}", "version": 1, "title": f"Old {idx}"},
            }
            for idx in range(55)
        ]
        entries = [
            {
                "key": it["key"],
                "payload": {**it["data"], "title": f"New {idx}"},
            }
            for idx, it in enumerate(items)
        ]
        zot = BatchCountingZotero(items)
        res = zsync.update_zotero_items_batch(zot, entries)

        self.assertEqual(len(res["confirmed"]), 55)
        self.assertEqual(len(res["failed"]), 0)
        self.assertEqual([len(batch) for batch in zot.update_items_calls], [50, 5])

    def test_sync_item_collections_optimistic_write_uses_0_gets_when_current(self):
        item = {
            "key": "ITEM1",
            "version": 10,
            "data": {
                "key": "ITEM1",
                "version": 10,
                "collections": ["OLDCOL", "FREEFORM"],
            },
        }
        zot = BatchCountingZotero([item])
        changed = zsync.sync_item_collections_to_drive_collection(
            zot,
            "ITEM1",
            "NEWCOL",
            {"OLDCOL": {}, "NEWCOL": {}},
            item=item,
        )

        self.assertTrue(changed)
        self.assertEqual(zot.item_calls, [])
        self.assertEqual(len(zot.update_item_calls), 1)
        self.assertEqual(item["data"]["collections"], ["FREEFORM", "NEWCOL"])
        self.assertEqual(item["version"], 11)

    def test_ensure_drive_content_collections_chunks_over_50_siblings_and_skips_failed_parent_children(self):
        drive_root = Path(self.tmpdir) / "wide"
        for idx in range(55):
            folder = drive_root / f"Dir_{idx:03d}"
            folder.mkdir(parents=True)
            (folder / "doc.pdf").write_bytes(b"%PDF-1.4")
        child = drive_root / "Dir_002" / "SubChild"
        child.mkdir(parents=True)
        (child / "sub.pdf").write_bytes(b"%PDF-1.4")

        class PartialFailCollectionZotero(BatchCountingZotero):
            def create_collection(self, payloads, last_modified=None):
                res = super().create_collection(payloads, last_modified=last_modified)
                # Simulate Dir_002 failing to return a key
                for idx, entry in enumerate(payloads):
                    if entry["name"] == "Dir_002":
                        res["successful"].pop(str(idx), None)
                return res

        zot = PartialFailCollectionZotero()
        collection_by_key = {}
        collection_path_to_key = {}
        stats = {}
        changed = zsync.ensure_drive_content_collections(
            zot,
            str(drive_root),
            collection_by_key,
            collection_path_to_key,
            stats,
        )

        self.assertTrue(changed)
        self.assertEqual(stats["created_zotero_collections_from_drive"], 54)
        self.assertEqual([len(batch) for batch in zot.create_collection_calls], [50, 5])
        self.assertNotIn("dir_002", collection_path_to_key)
        self.assertNotIn("dir_002/subchild", collection_path_to_key)

    def test_make_tag_conflict_rebuilder_add_mode(self):
        rebuild = zsync._make_tag_conflict_rebuilder("revisar-titulo")

        self.assertIs(rebuild({}, {"data": {"key": "A1", "deleted": 1, "tags": []}}), False)
        self.assertIs(rebuild({}, {"key": "A1", "deleted": True, "tags": []}), False)

        already_tagged = {"data": {"key": "A1", "version": 5, "tags": [{"tag": "revisar-titulo"}]}}
        self.assertIsNone(rebuild({}, already_tagged))

        fresh_item = {"data": {"key": "A1", "version": 5, "tags": [{"tag": "keep"}, "raw"]}}
        updated = rebuild({}, fresh_item)
        self.assertIsInstance(updated, dict)
        self.assertEqual(updated["version"], 5)
        self.assertEqual(updated["tags"], [{"tag": "keep"}, "raw", {"tag": "revisar-titulo"}])
        self.assertEqual(fresh_item["data"]["tags"], [{"tag": "keep"}, "raw"])

    def test_make_tag_conflict_rebuilder_remove_mode(self):
        rebuild = zsync._make_tag_conflict_rebuilder("revisar-duplicata", remove=True)

        self.assertIs(rebuild({}, {"data": {"key": "B1", "deleted": 1, "tags": [{"tag": "revisar-duplicata"}]}}), False)

        without_tag = {"data": {"key": "B1", "version": 7, "tags": [{"tag": "keep"}]}}
        self.assertIsNone(rebuild({}, without_tag))

        fresh_item = {
            "data": {
                "key": "B1",
                "version": 7,
                "tags": [{"tag": "revisar-duplicata"}, {"tag": "keep"}, "raw"],
            }
        }
        updated = rebuild({}, fresh_item)
        self.assertIsInstance(updated, dict)
        self.assertEqual(updated["version"], 7)
        self.assertEqual(updated["tags"], [{"tag": "keep"}, "raw"])
        self.assertEqual(
            fresh_item["data"]["tags"],
            [{"tag": "revisar-duplicata"}, {"tag": "keep"}, "raw"],
        )

    def test_propagate_confirmed_version(self):
        item_with_version = {"key": "V1", "version": 3, "data": {"key": "V1", "version": 3}}
        target_with_version = {"key": "V1", "version": 3}
        zsync._propagate_confirmed_version(item_with_version, target_with_version, 8)
        self.assertEqual(target_with_version["version"], 8)
        self.assertEqual(item_with_version["version"], 8)

        item_without_version = {"key": "V2", "data": {"key": "V2", "version": 3}}
        target_without_version = {"key": "V2", "version": 3}
        zsync._propagate_confirmed_version(item_without_version, target_without_version, 9)
        self.assertEqual(target_without_version["version"], 9)
        self.assertNotIn("version", item_without_version)

        item_none = {"key": "V3", "version": 4, "data": {"key": "V3", "version": 4}}
        target_none = {"key": "V3", "version": 4}
        zsync._propagate_confirmed_version(item_none, target_none, None)
        self.assertEqual(target_none["version"], 4)
        self.assertEqual(item_none["version"], 4)


if __name__ == "__main__":
    unittest.main()
