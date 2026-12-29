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

    def test_batch_mutate_item_tag_add_and_short_circuit(self):
        item_needs = {
            "key": "A1",
            "version": 2,
            "data": {"key": "A1", "version": 2, "title": "Alpha", "tags": [{"tag": "keep"}]},
        }
        item_already = {
            "key": "A2",
            "version": 3,
            "data": {"key": "A2", "version": 3, "title": "Beta", "tags": [{"tag": "revisar-titulo"}]},
        }
        item_second = {
            "key": "A3",
            "version": 4,
            "data": {"key": "A3", "version": 4, "title": "Gamma", "tags": []},
        }
        captured_batches = []
        captured_rebuilders = []

        def fake_batch(_zot, pending, rebuild_on_conflict=None):
            captured_batches.append(pending)
            captured_rebuilders.append(rebuild_on_conflict)
            # Payloads must be cloned so original item tags are not mutated before confirmation.
            self.assertEqual(item_needs["data"]["tags"], [{"tag": "keep"}])
            confirmed = {}
            for entry in pending:
                payload = dict(entry["payload"])
                payload["extra_server_field"] = "synced"
                confirmed[entry["key"]] = {"data": payload, "version": payload["version"] + 1}
            return {"confirmed": confirmed, "failed": {}}

        fake_zot = unittest.mock.Mock()
        with unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_batch):
            confirmed_keys = zsync._batch_mutate_item_tag(
                fake_zot,
                [("A1", item_needs), ("A2", item_already), ("A3", item_second)],
                "revisar-titulo",
                remove=False,
                failure_log_format="[TEST] Falha ao aplicar em %s: %s",
                replace_item_data=True,
            )

        self.assertEqual(confirmed_keys, ["A1", "A3"])
        self.assertEqual(len(captured_batches), 1)
        self.assertEqual([entry["key"] for entry in captured_batches[0]], ["A1", "A3"])
        self.assertEqual(item_needs["version"], 3)
        self.assertEqual(item_needs["data"]["version"], 3)
        self.assertEqual(item_needs["data"]["extra_server_field"], "synced")
        self.assertEqual(item_needs["data"]["tags"], [{"tag": "keep"}, {"tag": "revisar-titulo"}])
        self.assertEqual(item_second["version"], 5)
        self.assertEqual(item_second["data"]["tags"], [{"tag": "revisar-titulo"}])
        # Conflict rebuilder should be configured for add mode.
        rebuilt = captured_rebuilders[0]({}, {"data": {"key": "A1", "version": 9, "tags": []}})
        self.assertEqual(rebuilt["tags"], [{"tag": "revisar-titulo"}])

        # Short-circuit when no candidate needs a change or tag_name is empty.
        with unittest.mock.patch.object(zsync, "update_zotero_items_batch") as mock_batch:
            self.assertEqual(
                zsync._batch_mutate_item_tag(
                    fake_zot,
                    [("A1", item_needs), ("A2", item_already)],
                    "revisar-titulo",
                    remove=False,
                    failure_log_format="[TEST] Falha ao aplicar em %s: %s",
                ),
                [],
            )
            self.assertEqual(
                zsync._batch_mutate_item_tag(
                    fake_zot,
                    [("A1", item_needs)],
                    "",
                    remove=False,
                    failure_log_format="[TEST] Falha ao aplicar em %s: %s",
                ),
                [],
            )
            mock_batch.assert_not_called()

    def test_batch_mutate_item_tag_remove_failures_and_mutation_modes(self):
        # 1. Partial failure logging in remove mode with replace_item_data=False (in-place tag update).
        original_data_ok = {
            "key": "R1",
            "version": 5,
            "title": "Keep Me",
            "tags": [{"tag": "revisar-duplicata"}, {"tag": "manter"}],
        }
        item_ok = {"key": "R1", "version": 5, "data": original_data_ok}
        item_fail = {
            "key": "R2",
            "version": 6,
            "data": {"key": "R2", "version": 6, "tags": [{"tag": "revisar-duplicata"}]},
        }
        item_fallback = {
            "key": "R3",
            "version": 7,
            "data": {"key": "R3", "version": 7, "tags": [{"tag": "revisar-duplicata"}, {"tag": "stay"}]},
        }
        item_untagged = {
            "key": "R4",
            "version": 8,
            "data": {"key": "R4", "version": 8, "tags": [{"tag": "other"}]},
        }

        def fake_partial_batch(_zot, pending, rebuild_on_conflict=None):
            rebuilt = rebuild_on_conflict({}, {"data": {"key": "R1", "version": 9, "tags": [{"tag": "revisar-duplicata"}]}})
            self.assertEqual(rebuilt["tags"], [])
            return {
                "confirmed": {
                    "R1": {
                        "data": {"key": "R1", "version": 6, "tags": [{"tag": "manter"}], "serverOnly": True},
                        "version": 6,
                    },
                    "R3": {
                        # Omitting "tags" exercises fallback to expected_tags.
                        "data": {"key": "R3", "version": 8},
                        "version": 8,
                    },
                },
                "failed": {
                    "R2": RuntimeError("boom-412"),
                },
            }

        fake_zot = unittest.mock.Mock()
        with (
            unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_partial_batch),
            self.assertLogs(level="WARNING") as captured_logs,
        ):
            confirmed = zsync._batch_mutate_item_tag(
                fake_zot,
                [("R1", item_ok), ("R2", item_fail), ("R3", item_fallback), ("R4", item_untagged)],
                "revisar-duplicata",
                remove=True,
                failure_log_format="[TAG] Falha ao remover tag de revisão do item %s: %s",
                mutate_items=True,
                replace_item_data=False,
            )

        self.assertEqual(confirmed, ["R1", "R3"])
        self.assertTrue(
            any("[TAG] Falha ao remover tag de revisão do item R2: boom-412" in msg for msg in captured_logs.output)
        )
        # In-place update preserves item["data"] dict identity and does not inject serverOnly.
        self.assertIs(item_ok["data"], original_data_ok)
        self.assertEqual(item_ok["data"]["tags"], [{"tag": "manter"}])
        self.assertEqual(item_ok["data"]["version"], 6)
        self.assertEqual(item_ok["version"], 6)
        self.assertNotIn("serverOnly", item_ok["data"])
        # Failed item remains untouched.
        self.assertEqual(item_fail["data"]["tags"], [{"tag": "revisar-duplicata"}])
        self.assertEqual(item_fail["version"], 6)
        # Fallback to expected_tags when confirmed data omits "tags".
        self.assertEqual(item_fallback["data"]["tags"], [{"tag": "stay"}])
        self.assertEqual(item_fallback["version"], 8)

        # 2. mutate_items=False returns confirmed keys without mutating local items.
        item_nomut = {
            "key": "NM1",
            "version": 2,
            "data": {"key": "NM1", "version": 2, "tags": [{"tag": "revisar-duplicata"}, {"tag": "keep"}]},
        }

        def fake_nomut_batch(_zot, pending, rebuild_on_conflict=None):
            return {
                "confirmed": {
                    "NM1": {"data": {"key": "NM1", "version": 3, "tags": [{"tag": "keep"}]}, "version": 3},
                },
                "failed": {},
            }

        with unittest.mock.patch.object(zsync, "update_zotero_items_batch", side_effect=fake_nomut_batch):
            confirmed_nomut = zsync._batch_mutate_item_tag(
                fake_zot,
                [("NM1", item_nomut)],
                "revisar-duplicata",
                remove=True,
                failure_log_format="[TAG] Falha ao remover tag de revisão do item %s: %s",
                mutate_items=False,
                replace_item_data=False,
            )

        self.assertEqual(confirmed_nomut, ["NM1"])
        self.assertEqual(item_nomut["version"], 2)
        self.assertEqual(item_nomut["data"]["version"], 2)
        self.assertEqual(item_nomut["data"]["tags"], [{"tag": "revisar-duplicata"}, {"tag": "keep"}])

    def test_cow_reconcile_pass1_main_loop_pass2_avoids_412_and_preserves_cache_for_50_and_250_items(self):
        for total_moved, expected_requests in ((50, 1), (250, 5)):
            with self.subTest(total_moved=total_moved):
                run_root = Path(self.tmpdir) / f"cow_{total_moved}"
                drive_dir = run_root / "drive"
                local_dir = run_root / "local"
                (drive_dir / "B").mkdir(parents=True)
                local_dir.mkdir(parents=True)

                collections = {
                    "COLA": {"relative_path": "A", "name": "A"},
                    "COLB": {"relative_path": "B", "name": "B"},
                }
                path_to_key = {"a": "COLA", "b": "COLB"}

                standalone_count = 5
                parent_count = total_moved - standalone_count
                cached_parents: dict[str, dict] = {}
                cached_attachments: list[dict] = []
                drive_name_index: dict[str, str] = {}
                drive_aggressive_index: dict[str, str] = {}
                key_to_path: dict[str, str] = {}
                server_items: list[dict] = []

                for idx in range(parent_count):
                    pkey = f"P{idx:03d}"
                    akey = f"A{idx:03d}"
                    fname = f"Paper {idx:03d} - Silva 2024.pdf"
                    payload_bytes = f"%PDF-1.4 parent-{total_moved}-{idx:03d}".encode("utf-8")
                    drive_pdf = drive_dir / "B" / fname
                    local_pdf = local_dir / f"{akey}.pdf"
                    drive_pdf.write_bytes(payload_bytes)
                    local_pdf.write_bytes(payload_bytes)

                    parent_item = {
                        "key": pkey,
                        "version": 7,
                        "data": {
                            "key": pkey,
                            "version": 7,
                            "itemType": "journalArticle",
                            "title": f"Paper {idx:03d}",
                            "date": "2024",
                            "creators": [{"creatorType": "author", "lastName": "Silva"}],
                            "collections": ["COLA", "UNMANAGED"],
                        },
                    }
                    cached_parents[pkey] = parent_item
                    server_items.append(parent_item)
                    cached_attachments.append(_make_attachment(akey, fname, parent=pkey, version=1))
                    drive_name_index[zsync.normalize_filename(fname)] = str(drive_pdf)
                    drive_aggressive_index[zsync.normalize_aggressive(fname)] = str(drive_pdf)
                    key_to_path[akey] = str(local_pdf)

                for idx in range(standalone_count):
                    skey = f"S{idx:03d}"
                    fname = f"Standalone {idx:03d}.pdf"
                    payload_bytes = f"%PDF-1.4 standalone-{total_moved}-{idx:03d}".encode("utf-8")
                    drive_pdf = drive_dir / "B" / fname
                    local_pdf = local_dir / f"{skey}.pdf"
                    drive_pdf.write_bytes(payload_bytes)
                    local_pdf.write_bytes(payload_bytes)

                    standalone_item = {
                        "key": skey,
                        "version": 3,
                        "data": {
                            "key": skey,
                            "version": 3,
                            "itemType": "attachment",
                            "linkMode": "imported_file",
                            "contentType": "application/pdf",
                            "filename": fname,
                            "collections": ["COLA"],
                        },
                    }
                    cached_attachments.append(standalone_item)
                    server_items.append(standalone_item)
                    drive_name_index[zsync.normalize_filename(fname)] = str(drive_pdf)
                    drive_aggressive_index[zsync.normalize_aggressive(fname)] = str(drive_pdf)
                    key_to_path[skey] = str(local_pdf)

                # Trashed parent must be skipped and left unchanged.
                trashed_fname = "Trashed Item - Silva 2024.pdf"
                trashed_drive = drive_dir / "B" / trashed_fname
                trashed_local = local_dir / "ATRS.pdf"
                trashed_drive.write_bytes(b"%PDF-1.4 trashed")
                trashed_local.write_bytes(b"%PDF-1.4 trashed")
                trashed_parent = {
                    "key": "PTRS",
                    "version": 7,
                    "data": {
                        "key": "PTRS",
                        "version": 7,
                        "deleted": 1,
                        "itemType": "journalArticle",
                        "title": "Trashed Item",
                        "date": "2024",
                        "creators": [{"creatorType": "author", "lastName": "Silva"}],
                        "collections": ["COLA"],
                    },
                }
                cached_parents["PTRS"] = trashed_parent
                server_items.append(trashed_parent)
                cached_attachments.append(_make_attachment("ATRS", trashed_fname, parent="PTRS", version=1))
                drive_name_index[zsync.normalize_filename(trashed_fname)] = str(trashed_drive)
                drive_aggressive_index[zsync.normalize_aggressive(trashed_fname)] = str(trashed_drive)
                key_to_path["ATRS"] = str(trashed_local)

                # Snapshot original cache state to assert strict immutability.
                cached_parents_before = copy.deepcopy(cached_parents)
                cached_attachments_before = copy.deepcopy(cached_attachments)

                # Per-run lookup maps (same pattern as run_sync_mode).
                parent_items_by_key = dict(cached_parents)
                all_attachments = cached_attachments
                attachment_items_by_key = zsync.build_item_by_key(all_attachments)

                zot = BatchCountingZotero(server_items)
                stats: dict = {}
                move_evidence: dict = {}

                with patch.object(zsync, "TARGET_FOLDER", str(drive_dir)):
                    # Stage 1: Pass 1 batch reconciliation with mutate_items=False
                    updated_standalone = zsync.reconcile_drive_collection_paths(
                        zot,
                        all_attachments,
                        parent_items_by_key,
                        collections,
                        path_to_key,
                        drive_name_index,
                        drive_aggressive_index,
                        key_to_path,
                        stats,
                        set(),
                        move_evidence=move_evidence,
                        mutate_items=False,
                    )
                    all_attachments = zsync._apply_standalone_attachment_updates(
                        all_attachments,
                        attachment_items_by_key,
                        updated_standalone,
                    )

                    # Stage 2: Main file loop calling sync_item_collections_to_drive_collection(mutate_item=False)
                    for att in all_attachments:
                        akey = att["key"]
                        pkey = att["data"].get("parentItem")
                        target_key = pkey or akey
                        target_item = parent_items_by_key.get(pkey) if pkey else attachment_items_by_key.get(akey)
                        target_store = parent_items_by_key if pkey else attachment_items_by_key
                        changed = zsync.sync_item_collections_to_drive_collection(
                            zot,
                            target_key,
                            "COLB",
                            collections,
                            item=target_item,
                            mutate_item=False,
                            item_store=target_store,
                        )
                        self.assertFalse(changed)

                    # Stage 3: Pass 2 reconciliation with mutate_items=False
                    updated_standalone_pass2 = zsync.reconcile_drive_collection_paths(
                        zot,
                        all_attachments,
                        parent_items_by_key,
                        collections,
                        path_to_key,
                        drive_name_index,
                        drive_aggressive_index,
                        key_to_path,
                        stats,
                        set(),
                        move_evidence=move_evidence,
                        mutate_items=False,
                    )
                    self.assertEqual(updated_standalone_pass2, {})

                total_api_requests = (
                    len(zot.update_items_calls) + len(zot.update_item_calls) + len(zot.item_calls)
                )
                self.assertEqual(stats["drive_authoritative_collection_updates"], total_moved)
                self.assertEqual(len(zot.update_items_calls), expected_requests)
                self.assertEqual(len(zot.update_item_calls), 0)
                self.assertEqual(len(zot.item_calls), 0)
                self.assertEqual(total_api_requests, expected_requests)
                self.assertEqual(len(move_evidence[("COLA", "COLB")]), total_moved)

                # Per-run maps reflect updated collections and versions.
                self.assertEqual(parent_items_by_key["P000"]["data"]["collections"], ["UNMANAGED", "COLB"])
                self.assertEqual(parent_items_by_key["P000"]["version"], 8)
                self.assertEqual(attachment_items_by_key["S000"]["data"]["collections"], ["COLB"])
                self.assertEqual(attachment_items_by_key["S000"]["version"], 4)
                self.assertIs(parent_items_by_key["PTRS"], cached_parents["PTRS"])

                # Original ZoteroLibraryCache dicts and list were never mutated.
                self.assertEqual(cached_parents, cached_parents_before)
                self.assertEqual(cached_attachments, cached_attachments_before)
                self.assertIsNot(all_attachments, cached_attachments)

    def test_cow_reconcile_parent_only_does_not_copy_all_attachments_and_keeps_failed_unchanged(self):
        drive_dir = Path(self.tmpdir) / "cow_parent_only_drive"
        local_dir = Path(self.tmpdir) / "cow_parent_only_local"
        (drive_dir / "B").mkdir(parents=True)
        local_dir.mkdir(parents=True)

        collections = {
            "COLA": {"relative_path": "A", "name": "A"},
            "COLB": {"relative_path": "B", "name": "B"},
        }
        path_to_key = {"a": "COLA", "b": "COLB"}

        cached_parents: dict[str, dict] = {}
        cached_attachments: list[dict] = []
        drive_name_index: dict[str, str] = {}
        drive_aggressive_index: dict[str, str] = {}
        key_to_path: dict[str, str] = {}

        for key_suffix in ("OK", "FAIL"):
            pkey = f"P{key_suffix}"
            akey = f"A{key_suffix}"
            fname = f"Doc {key_suffix} - Silva 2024.pdf"
            payload = f"%PDF-1.4 {key_suffix}".encode("utf-8")
            drive_pdf = drive_dir / "B" / fname
            local_pdf = local_dir / f"{akey}.pdf"
            drive_pdf.write_bytes(payload)
            local_pdf.write_bytes(payload)

            cached_parents[pkey] = {
                "key": pkey,
                "version": 5,
                "data": {
                    "key": pkey,
                    "version": 5,
                    "itemType": "journalArticle",
                    "title": f"Doc {key_suffix}",
                    "date": "2024",
                    "creators": [{"creatorType": "author", "lastName": "Silva"}],
                    "collections": ["COLA"],
                },
            }
            cached_attachments.append(_make_attachment(akey, fname, parent=pkey, version=1))
            drive_name_index[zsync.normalize_filename(fname)] = str(drive_pdf)
            drive_aggressive_index[zsync.normalize_aggressive(fname)] = str(drive_pdf)
            key_to_path[akey] = str(local_pdf)

        parent_items_by_key = dict(cached_parents)
        attachment_items_by_key = zsync.build_item_by_key(cached_attachments)
        zot = BatchCountingZotero(list(cached_parents.values()), reject_keys={"PFAIL"})
        stats: dict = {}

        with patch.object(zsync, "TARGET_FOLDER", str(drive_dir)):
            updated_standalone = zsync.reconcile_drive_collection_paths(
                zot,
                cached_attachments,
                parent_items_by_key,
                collections,
                path_to_key,
                drive_name_index,
                drive_aggressive_index,
                key_to_path,
                stats,
                set(),
                mutate_items=False,
            )

        self.assertEqual(updated_standalone, {})
        all_attachments = zsync._apply_standalone_attachment_updates(
            cached_attachments,
            attachment_items_by_key,
            updated_standalone,
        )
        # No standalone updates -> original list reused without allocating a copy.
        self.assertIs(all_attachments, cached_attachments)
        # Confirmed parent rebound via copy-on-write; original cache dict untouched.
        self.assertEqual(parent_items_by_key["POK"]["data"]["collections"], ["COLB"])
        self.assertEqual(parent_items_by_key["POK"]["version"], 6)
        self.assertEqual(cached_parents["POK"]["data"]["collections"], ["COLA"])
        self.assertEqual(cached_parents["POK"]["version"], 5)
        # Rejected parent left pointing to original entry.
        self.assertIs(parent_items_by_key["PFAIL"], cached_parents["PFAIL"])
        self.assertEqual(parent_items_by_key["PFAIL"]["data"]["collections"], ["COLA"])

    def test_sync_item_collections_cow_item_store_propagates_confirmed_write_and_412_reload(self):
        collections = {"OLDCOL": {}, "NEWCOL": {}}

        # Case 1: Confirmed write with mutate_item=False writes copy into item_store without mutating original.
        original_item = {
            "key": "ITEM1",
            "version": 10,
            "data": {
                "key": "ITEM1",
                "version": 10,
                "collections": ["OLDCOL", "FREEFORM"],
            },
        }
        original_snapshot = copy.deepcopy(original_item)
        item_store = {"ITEM1": original_item}
        zot = BatchCountingZotero([original_item])

        changed = zsync.sync_item_collections_to_drive_collection(
            zot,
            "ITEM1",
            "NEWCOL",
            collections,
            item=item_store["ITEM1"],
            mutate_item=False,
            item_store=item_store,
        )
        self.assertTrue(changed)
        self.assertEqual(original_item, original_snapshot)
        self.assertIsNot(item_store["ITEM1"], original_item)
        self.assertEqual(item_store["ITEM1"]["data"]["collections"], ["FREEFORM", "NEWCOL"])
        self.assertEqual(item_store["ITEM1"]["version"], 11)
        self.assertEqual(item_store["ITEM1"]["data"]["version"], 11)

        # Follow-up call reads updated item_store entry -> 0 extra API calls.
        changed_again = zsync.sync_item_collections_to_drive_collection(
            zot,
            "ITEM1",
            "NEWCOL",
            collections,
            item=item_store["ITEM1"],
            mutate_item=False,
            item_store=item_store,
        )
        self.assertFalse(changed_again)
        self.assertEqual(len(zot.update_item_calls), 1)
        self.assertEqual(len(zot.item_calls), 0)

        # Case 2: HTTP 412 reload where server already has NEWCOL writes fresh copy into item_store.
        stale_item = {
            "key": "ITEM2",
            "version": 5,
            "data": {
                "key": "ITEM2",
                "version": 5,
                "collections": ["OLDCOL"],
            },
        }
        stale_snapshot = copy.deepcopy(stale_item)
        server_already_aligned = {
            "key": "ITEM2",
            "version": 9,
            "data": {
                "key": "ITEM2",
                "version": 9,
                "collections": ["NEWCOL"],
            },
        }
        item_store_412 = {"ITEM2": stale_item}
        zot_412 = BatchCountingZotero([server_already_aligned])

        changed_412 = zsync.sync_item_collections_to_drive_collection(
            zot_412,
            "ITEM2",
            "NEWCOL",
            collections,
            item=item_store_412["ITEM2"],
            mutate_item=False,
            item_store=item_store_412,
        )
        self.assertFalse(changed_412)
        self.assertEqual(stale_item, stale_snapshot)
        self.assertIsNot(item_store_412["ITEM2"], stale_item)
        self.assertEqual(item_store_412["ITEM2"]["data"]["collections"], ["NEWCOL"])
        self.assertEqual(item_store_412["ITEM2"]["version"], 9)
        self.assertEqual(item_store_412["ITEM2"]["data"]["version"], 9)
        self.assertEqual(len(zot_412.update_item_calls), 1)
        self.assertEqual(zot_412.item_calls, ["ITEM2"])

        # Follow-up call sees refreshed item_store_412 entry -> 0 extra PUTs/GETs.
        changed_412_again = zsync.sync_item_collections_to_drive_collection(
            zot_412,
            "ITEM2",
            "NEWCOL",
            collections,
            item=item_store_412["ITEM2"],
            mutate_item=False,
            item_store=item_store_412,
        )
        self.assertFalse(changed_412_again)
        self.assertEqual(len(zot_412.update_item_calls), 1)
        self.assertEqual(zot_412.item_calls, ["ITEM2"])


class LoopBatchedCollectionUpdateTests(unittest.TestCase):
    """End-to-end and unit regressions for batching PDF-loop collection updates."""

    def _run_sync_with_fixtures(
        self,
        *,
        drive_dir: Path,
        storage_dir: Path,
        quarantine_dir: Path,
        zot: BatchCountingZotero,
        attachments: list[dict],
        bibliographic_items: list[dict],
        collections: list[dict],
        desktop_available: bool = False,
        desktop_import_side_effect=None,
        select_parent_side_effect=None,
        extra_patches: list | None = None,
    ):
        from contextlib import ExitStack

        existing_filenames = {}
        existing_filenames_aggressive = {}
        for att in attachments:
            fname = att["data"].get("filename") or att["data"].get("title") or ""
            info = {
                "original": fname,
                "key": att["key"],
                "dateModified": att["data"].get("dateModified"),
            }
            existing_filenames[zsync.normalize_filename(fname)] = info
            existing_filenames_aggressive[zsync.normalize_aggressive(fname)] = info

        patches = [
            patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
            patch.object(zsync, "QUARANTINE_DIR", str(quarantine_dir)),
            patch.object(zsync, "HASH_CACHE", {}),
            patch.object(zsync, "ensure_single_instance"),
            patch.object(zsync, "purge_quarantine"),
            patch.object(zsync, "purge_old_logs"),
            patch.object(zsync, "preflight_checks", return_value=[]),
            patch.object(zsync, "publish_sync_status"),
            patch.object(zsync, "preprocess_drive_duplicate_folders"),
            patch.object(zsync, "check_environment_requirements"),
            patch.object(zsync, "connect_zotero_client", return_value=zot),
            patch.object(
                zsync,
                "collect_all_attachments",
                return_value=(attachments, existing_filenames, existing_filenames_aggressive),
            ),
            patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
            patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
            patch.object(zsync, "collect_all_bibliographic_items", return_value=bibliographic_items),
            patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
            patch.object(zsync, "fetch_zotero_collections", return_value=collections),
            patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
            patch.object(zsync, "ensure_drive_content_collections", return_value=False),
            patch.object(zsync, "ensure_unified_vault_collection_directories"),
            patch.object(zsync, "ensure_desktop_recognizer_available", return_value=desktop_available),
            patch.object(zsync, "reconcile_drive_collection_paths", return_value={}),
            patch.object(zsync, "probe_pdf_content_read", return_value=True),
            patch.object(zsync, "sync_no_ocr_tags", return_value=[]),
            patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
            patch.object(zsync, "clear_stale_review_duplicate_tags"),
            patch.object(zsync, "materialize_zotero_attachments_to_drive"),
            patch.object(zsync, "prune_superseded_collections", return_value=False),
            patch.object(zsync, "web_cache_enabled", return_value=False),
            patch.object(zsync, "write_folder_ledger_if_clean"),
            patch.object(zsync, "apply_run_events_to_stats"),
            patch.object(zsync, "update_pending_import_queue_files"),
            patch.object(zsync, "save_hash_cache"),
        ]
        if desktop_import_side_effect is not None:
            patches.append(
                patch.object(zsync, "import_attachment_via_desktop", side_effect=desktop_import_side_effect)
            )
        if select_parent_side_effect is not None:
            patches.append(
                patch.object(zsync, "select_parent_for_new_attachment", side_effect=select_parent_side_effect)
            )
        if extra_patches:
            patches.extend(extra_patches)

        with ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            return zsync.run_sync_mode(
                notification_policy={
                    "announce_start": False,
                    "announce_completion": False,
                }
            )

    def _make_collections(self) -> list[dict]:
        return [
            {
                "key": "COLA0001",
                "version": 1,
                "data": {"key": "COLA0001", "version": 1, "name": "FolderA", "parentCollection": False},
            },
            {
                "key": "COLB0002",
                "version": 1,
                "data": {"key": "COLB0002", "version": 1, "name": "FolderB", "parentCollection": False},
            },
        ]

    def test_execute_sync_body_batches_100_matched_pdfs_into_2_posts_and_preserves_drive_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            drive_dir = Path(tmp) / "drive"
            storage_dir = Path(tmp) / "storage"
            quarantine_dir = Path(tmp) / "quarantine"
            (drive_dir / "FolderA").mkdir(parents=True)
            (drive_dir / "FolderB").mkdir(parents=True)
            storage_dir.mkdir()
            quarantine_dir.mkdir()

            parents = []
            attachments = []
            for idx in range(100):
                pkey = f"PAR{idx:05d}"
                akey = f"ATT{idx:05d}"
                fname = f"Article_{idx:03d}.pdf"
                content = f"%PDF-1.4\narticle-{idx:03d}\n%%EOF\n".encode("utf-8")
                (drive_dir / "FolderB" / fname).write_bytes(content)
                att_dir = storage_dir / akey
                att_dir.mkdir()
                (att_dir / fname).write_bytes(content)

                parents.append(
                    {
                        "key": pkey,
                        "version": 4,
                        "data": {
                            "key": pkey,
                            "version": 4,
                            "itemType": "journalArticle",
                            "title": f"Article {idx:03d}",
                            "collections": ["COLA0001"],
                        },
                    }
                )
                attachments.append(_make_attachment(akey, fname, parent=pkey, version=2))

            original_parents_snapshot = copy.deepcopy(parents)
            zot = BatchCountingZotero(parents)

            self._run_sync_with_fixtures(
                drive_dir=drive_dir,
                storage_dir=storage_dir,
                quarantine_dir=quarantine_dir,
                zot=zot,
                attachments=attachments,
                bibliographic_items=parents,
                collections=self._make_collections(),
            )

            self.assertEqual(len(zot.update_items_calls), 2)
            self.assertEqual([len(call) for call in zot.update_items_calls], [50, 50])
            self.assertEqual(len(zot.update_item_calls), 0)
            self.assertEqual(len(zot.item_calls), 0)
            self.assertEqual(parents, original_parents_snapshot)
            for idx in range(100):
                pkey = f"PAR{idx:05d}"
                fname = f"Article_{idx:03d}.pdf"
                self.assertEqual(zot.items_by_key[pkey]["data"]["collections"], ["COLB0002"])
                self.assertTrue((drive_dir / "FolderB" / fname).exists())
                self.assertFalse((drive_dir / "FolderA" / fname).exists())

    def test_execute_sync_body_caso4_50_cached_parents_zero_gets_and_1_post(self):
        with tempfile.TemporaryDirectory() as tmp:
            drive_dir = Path(tmp) / "drive"
            storage_dir = Path(tmp) / "storage"
            quarantine_dir = Path(tmp) / "quarantine"
            (drive_dir / "FolderB").mkdir(parents=True)
            storage_dir.mkdir()
            quarantine_dir.mkdir()

            parents = []
            parent_by_filename = {}
            for idx in range(50):
                pkey = f"PAR{idx:05d}"
                fname = f"Import_{idx:03d}.pdf"
                content = f"%PDF-1.4\nimport-{idx:03d}\n%%EOF\n".encode("utf-8")
                (drive_dir / "FolderB" / fname).write_bytes(content)
                parent_item = {
                    "key": pkey,
                    "version": 6,
                    "data": {
                        "key": pkey,
                        "version": 6,
                        "itemType": "journalArticle",
                        "title": f"Import {idx:03d}",
                        "collections": ["COLA0001"],
                    },
                }
                parents.append(parent_item)
                parent_by_filename[fname] = {
                    "key": pkey,
                    "score": 0.99,
                    "title": parent_item["data"]["title"],
                    "item": parent_item,
                }

            original_parents_snapshot = copy.deepcopy(parents)
            zot = BatchCountingZotero(parents)
            imported_counter = {"n": 0}

            def fake_select_parent(file_name, _index):
                match = parent_by_filename.get(file_name)
                return (match, [match]) if match else (None, [])

            def fake_desktop_import(file_path, _col_key, parent_key=None, auto_recognize=False):
                imported_counter["n"] += 1
                new_att_key = f"NEW{imported_counter['n']:05d}"
                return {
                    "attachmentKey": new_att_key,
                    "attachmentFilename": os.path.basename(file_path),
                    "parentKey": parent_key,
                }

            self._run_sync_with_fixtures(
                drive_dir=drive_dir,
                storage_dir=storage_dir,
                quarantine_dir=quarantine_dir,
                zot=zot,
                attachments=[],
                bibliographic_items=parents,
                collections=self._make_collections(),
                desktop_available=True,
                desktop_import_side_effect=fake_desktop_import,
                select_parent_side_effect=fake_select_parent,
            )

            self.assertEqual(len(zot.item_calls), 0)
            self.assertEqual(len(zot.update_items_calls), 1)
            self.assertEqual(len(zot.update_items_calls[0]), 50)
            self.assertEqual(len(zot.update_item_calls), 0)
            self.assertEqual(parents, original_parents_snapshot)
            for idx in range(50):
                pkey = f"PAR{idx:05d}"
                self.assertEqual(zot.items_by_key[pkey]["data"]["collections"], ["COLB0002"])

    def test_execute_sync_body_standalone_updates_rebuild_all_attachments_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            drive_dir = Path(tmp) / "drive"
            storage_dir = Path(tmp) / "storage"
            quarantine_dir = Path(tmp) / "quarantine"
            (drive_dir / "FolderA").mkdir(parents=True)
            (drive_dir / "FolderB").mkdir(parents=True)
            storage_dir.mkdir()
            quarantine_dir.mkdir()

            attachments = []
            for idx in range(60):
                akey = f"STD{idx:05d}"
                fname = f"Standalone_{idx:03d}.pdf"
                content = f"%PDF-1.4\nstandalone-{idx:03d}\n%%EOF\n".encode("utf-8")
                (drive_dir / "FolderB" / fname).write_bytes(content)
                att_dir = storage_dir / akey
                att_dir.mkdir()
                (att_dir / fname).write_bytes(content)

                att = _make_attachment(akey, fname, parent=None, version=3)
                att["data"]["collections"] = ["COLA0001"]
                attachments.append(att)

            original_attachments_snapshot = copy.deepcopy(attachments)
            zot = BatchCountingZotero(attachments)

            with patch.object(
                zsync,
                "_apply_standalone_attachment_updates",
                wraps=zsync._apply_standalone_attachment_updates,
            ) as apply_mock:
                self._run_sync_with_fixtures(
                    drive_dir=drive_dir,
                    storage_dir=storage_dir,
                    quarantine_dir=quarantine_dir,
                    zot=zot,
                    attachments=attachments,
                    bibliographic_items=[],
                    collections=self._make_collections(),
                )

            self.assertEqual(apply_mock.call_count, 1)
            self.assertEqual(len(apply_mock.call_args[0][2]), 60)
            self.assertEqual(len(zot.update_items_calls), 2)
            self.assertEqual([len(call) for call in zot.update_items_calls], [50, 10])
            self.assertEqual(len(zot.update_item_calls), 0)
            self.assertEqual(len(zot.item_calls), 0)
            self.assertEqual(attachments, original_attachments_snapshot)
            for idx in range(60):
                akey = f"STD{idx:05d}"
                fname = f"Standalone_{idx:03d}.pdf"
                self.assertEqual(zot.items_by_key[akey]["data"]["collections"], ["COLB0002"])
                self.assertTrue((drive_dir / "FolderB" / fname).exists())
                self.assertFalse((drive_dir / "FolderA" / fname).exists())

    def test_execute_sync_body_deduplicates_shared_parent_and_skips_trashed_and_ambiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            drive_dir = Path(tmp) / "drive"
            storage_dir = Path(tmp) / "storage"
            quarantine_dir = Path(tmp) / "quarantine"
            (drive_dir / "FolderA").mkdir(parents=True)
            (drive_dir / "FolderB").mkdir(parents=True)
            storage_dir.mkdir()
            quarantine_dir.mkdir()

            shared_parent = {
                "key": "PAR00001",
                "version": 5,
                "data": {
                    "key": "PAR00001",
                    "version": 5,
                    "itemType": "book",
                    "title": "Shared Parent",
                    "collections": ["COLA0001"],
                },
            }
            trashed_parent = {
                "key": "PAR00002",
                "version": 5,
                "data": {
                    "key": "PAR00002",
                    "version": 5,
                    "itemType": "book",
                    "title": "Trashed Parent",
                    "collections": ["COLA0001"],
                    "deleted": True,
                },
            }
            ambiguous_parent = {
                "key": "PAR00003",
                "version": 5,
                "data": {
                    "key": "PAR00003",
                    "version": 5,
                    "itemType": "book",
                    "title": "Ambiguous Parent",
                    "collections": ["COLA0001"],
                },
            }

            attachments = []
            # Two PDFs under the same parent in FolderB -> deduplicated to 1 write.
            for idx in (1, 2):
                akey = f"ATT0000{idx}"
                fname = f"Shared_{idx}.pdf"
                content = f"%PDF-1.4\nshared-{idx}\n%%EOF\n".encode("utf-8")
                (drive_dir / "FolderB" / fname).write_bytes(content)
                (storage_dir / akey).mkdir()
                (storage_dir / akey / fname).write_bytes(content)
                attachments.append(_make_attachment(akey, fname, parent="PAR00001", version=2))

            # Trashed parent PDF in FolderB -> skipped.
            trashed_content = b"%PDF-1.4\ntrashed\n%%EOF\n"
            (drive_dir / "FolderB" / "Trashed.pdf").write_bytes(trashed_content)
            (storage_dir / "ATT00003").mkdir()
            (storage_dir / "ATT00003" / "Trashed.pdf").write_bytes(trashed_content)
            attachments.append(_make_attachment("ATT00003", "Trashed.pdf", parent="PAR00002", version=2))

            # Ambiguous filename present in both FolderA and FolderB -> skipped.
            amb_content = b"%PDF-1.4\nambiguous\n%%EOF\n"
            (drive_dir / "FolderA" / "DuplicateName.pdf").write_bytes(amb_content)
            (drive_dir / "FolderB" / "DuplicateName.pdf").write_bytes(amb_content)
            (storage_dir / "ATT00004").mkdir()
            (storage_dir / "ATT00004" / "DuplicateName.pdf").write_bytes(amb_content)
            attachments.append(_make_attachment("ATT00004", "DuplicateName.pdf", parent="PAR00003", version=2))

            parents = [shared_parent, trashed_parent, ambiguous_parent]
            zot = BatchCountingZotero(parents)

            self._run_sync_with_fixtures(
                drive_dir=drive_dir,
                storage_dir=storage_dir,
                quarantine_dir=quarantine_dir,
                zot=zot,
                attachments=attachments,
                bibliographic_items=parents,
                collections=self._make_collections(),
            )

            self.assertEqual(len(zot.update_items_calls), 1)
            self.assertEqual([p["key"] for p in zot.update_items_calls[0]], ["PAR00001"])
            self.assertEqual(zot.items_by_key["PAR00001"]["data"]["collections"], ["COLB0002"])
            self.assertEqual(zot.items_by_key["PAR00002"]["data"]["collections"], ["COLA0001"])
            self.assertEqual(zot.items_by_key["PAR00003"]["data"]["collections"], ["COLA0001"])
            self.assertTrue((drive_dir / "FolderB" / "Shared_1.pdf").exists())
            self.assertTrue((drive_dir / "FolderB" / "Shared_2.pdf").exists())
            self.assertFalse((drive_dir / "FolderA" / "Shared_1.pdf").exists())
            self.assertFalse((drive_dir / "FolderA" / "Shared_2.pdf").exists())

    def test_flush_loop_collection_updates_412_conflict_retry_and_error_logging(self):
        collection_by_key = {
            "COLA0001": {"relative_path": "FolderA"},
            "COLB0002": {"relative_path": "FolderB"},
        }
        parent_ok = {
            "key": "PAR00001",
            "version": 4,
            "data": {"key": "PAR00001", "version": 4, "collections": ["COLA0001"]},
        }
        parent_conflict = {
            "key": "PAR00002",
            "version": 4,
            "data": {"key": "PAR00002", "version": 4, "collections": ["COLA0001"]},
        }
        parent_reject = {
            "key": "PAR00003",
            "version": 4,
            "data": {"key": "PAR00003", "version": 4, "collections": ["COLA0001"]},
        }
        standalone_ok = _make_attachment("STD00001", "Solo.pdf", parent=None, version=3)
        standalone_ok["data"]["collections"] = ["COLA0001"]

        parent_items_by_key = {
            "PAR00001": parent_ok,
            "PAR00002": parent_conflict,
            "PAR00003": parent_reject,
        }
        all_attachments = [standalone_ok]
        attachment_items_by_key = {"STD00001": standalone_ok}

        zot = BatchCountingZotero(
            [parent_ok, parent_conflict, parent_reject, standalone_ok],
            conflict_keys_once={"PAR00002"},
            reject_keys={"PAR00003"},
        )

        pending: dict[str, dict] = {}
        zsync._queue_loop_collection_update(
            pending, zot, "PAR00001", "COLB0002", collection_by_key,
            item=parent_ok, is_parent=True, marks_post_pass1_mutated=False,
        )
        zsync._queue_loop_collection_update(
            pending, zot, "PAR00002", "COLB0002", collection_by_key,
            item=parent_conflict, is_parent=True, marks_post_pass1_mutated=True,
        )
        zsync._queue_loop_collection_update(
            pending, zot, "PAR00003", "COLB0002", collection_by_key,
            item=parent_reject, is_parent=True, marks_post_pass1_mutated=True,
        )
        zsync._queue_loop_collection_update(
            pending, zot, "STD00001", "COLB0002", collection_by_key,
            item=standalone_ok, is_parent=False, marks_post_pass1_mutated=True,
        )

        logged_events = []
        with patch.object(
            zsync,
            "log_event",
            side_effect=lambda code, *args, **kwargs: logged_events.append((code, kwargs.get("subject"))),
        ):
            updated_attachments, any_updated, any_post_pass1_mutated = zsync._flush_loop_collection_updates(
                zot,
                pending,
                collection_by_key,
                parent_items_by_key,
                all_attachments,
                attachment_items_by_key,
            )

        self.assertTrue(any_updated)
        self.assertTrue(any_post_pass1_mutated)
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(zot.item_calls, ["PAR00002"])
        self.assertEqual(len(zot.update_item_calls), 1)
        self.assertEqual(zot.items_by_key["PAR00001"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(zot.items_by_key["PAR00002"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(zot.items_by_key["STD00001"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(parent_items_by_key["PAR00002"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(updated_attachments[0]["data"]["collections"], ["COLB0002"])
        self.assertIsNot(updated_attachments[0], standalone_ok)
        self.assertEqual(standalone_ok["data"]["collections"], ["COLA0001"])
        self.assertIn(("ZSW-COLL-001", "PAR00003"), logged_events)

    def test_execute_collection_alignment_batch_empty_pending_is_noop(self):
        zot = BatchCountingZotero([])
        parent_items_by_key: dict[str, dict] = {}
        updated_standalone, changed_entries = zsync._execute_collection_alignment_batch(
            zot,
            [],
            {"COLA0001": {"relative_path": "FolderA"}},
            parent_items_by_key,
            mutate_items=True,
        )
        self.assertEqual(updated_standalone, {})
        self.assertEqual(changed_entries, [])
        self.assertEqual(zot.update_items_calls, [])
        self.assertEqual(zot.update_item_calls, [])
        self.assertEqual(zot.item_calls, [])

    def test_execute_collection_alignment_batch_mutate_items_true(self):
        collection_by_key = {
            "COLA0001": {"relative_path": "FolderA"},
            "COLB0002": {"relative_path": "FolderB"},
        }
        parent_item = {
            "key": "PAR00001",
            "version": 4,
            "data": {"key": "PAR00001", "version": 4, "collections": ["COLA0001"]},
        }
        standalone_item = _make_attachment("STD00001", "Solo.pdf", parent=None, version=3)
        standalone_item["data"]["collections"] = ["COLA0001"]

        parent_items_by_key = {"PAR00001": parent_item}
        zot = BatchCountingZotero([parent_item, standalone_item])

        pending = [
            {
                "key": "PAR00001",
                "payload": {"key": "PAR00001", "version": 4, "collections": ["COLB0002"]},
                "item": parent_item,
                "fetched_item": parent_item,
                "is_parent": True,
                "drive_collection_key": "COLB0002",
                "current_collections": ["COLA0001"],
                "new_collections": ["COLB0002"],
            },
            {
                "key": "STD00001",
                "payload": {
                    **standalone_item["data"],
                    "collections": ["COLB0002"],
                },
                "item": standalone_item,
                "fetched_item": standalone_item,
                "is_parent": False,
                "drive_collection_key": "COLB0002",
                "current_collections": ["COLA0001"],
                "new_collections": ["COLB0002"],
            },
        ]

        with self.assertLogs(level="INFO") as captured_logs:
            updated_standalone, changed_entries = zsync._execute_collection_alignment_batch(
                zot,
                pending,
                collection_by_key,
                parent_items_by_key,
                mutate_items=True,
            )

        self.assertEqual(updated_standalone, {})
        self.assertEqual([e["key"] for e in changed_entries], ["PAR00001", "STD00001"])
        self.assertEqual(parent_item["data"]["collections"], ["COLB0002"])
        self.assertEqual(parent_item["version"], 5)
        self.assertEqual(parent_item["data"]["version"], 5)
        self.assertIs(parent_items_by_key["PAR00001"], parent_item)
        self.assertEqual(standalone_item["data"]["collections"], ["COLB0002"])
        self.assertEqual(standalone_item["version"], 4)
        self.assertTrue(
            any("[COLLECTION] Item PAR00001 now follows drive collection COLB0002" in msg for msg in captured_logs.output)
        )
        self.assertTrue(
            any("[COLLECTION] Item STD00001 now follows drive collection COLB0002" in msg for msg in captured_logs.output)
        )

    def test_execute_collection_alignment_batch_mutate_items_false_cow_and_fetched_fallback(self):
        collection_by_key = {
            "COLA0001": {"relative_path": "FolderA"},
            "COLB0002": {"relative_path": "FolderB"},
        }
        parent_orig = {
            "key": "PAR00001",
            "version": 4,
            "data": {"key": "PAR00001", "version": 4, "collections": ["COLA0001"]},
        }
        fetched_parent = {
            "key": "PAR00002",
            "version": 6,
            "data": {"key": "PAR00002", "version": 6, "collections": ["COLA0001"]},
        }
        standalone_orig = _make_attachment("STD00001", "Solo.pdf", parent=None, version=3)
        standalone_orig["data"]["collections"] = ["COLA0001"]

        parent_items_by_key = {"PAR00001": parent_orig}
        zot = BatchCountingZotero([parent_orig, fetched_parent, standalone_orig])

        pending = [
            {
                "key": "PAR00001",
                "payload": {"key": "PAR00001", "version": 4, "collections": ["COLB0002"]},
                "item": parent_orig,
                "fetched_item": parent_orig,
                "is_parent": True,
                "drive_collection_key": "COLB0002",
                "current_collections": ["COLA0001"],
                "new_collections": ["COLB0002"],
            },
            {
                "key": "PAR00002",
                "payload": {"key": "PAR00002", "version": 6, "collections": ["COLB0002"]},
                "item": None,
                "fetched_item": fetched_parent,
                "is_parent": True,
                "drive_collection_key": "COLB0002",
                "current_collections": ["COLA0001"],
                "new_collections": ["COLB0002"],
            },
            {
                "key": "STD00001",
                "payload": {
                    **standalone_orig["data"],
                    "collections": ["COLB0002"],
                },
                "item": standalone_orig,
                "fetched_item": standalone_orig,
                "is_parent": False,
                "drive_collection_key": "COLB0002",
                "current_collections": ["COLA0001"],
                "new_collections": ["COLB0002"],
            },
        ]

        updated_standalone, changed_entries = zsync._execute_collection_alignment_batch(
            zot,
            pending,
            collection_by_key,
            parent_items_by_key,
            mutate_items=False,
        )

        self.assertEqual([e["key"] for e in changed_entries], ["PAR00001", "PAR00002", "STD00001"])
        # Original objects are never mutated in copy-on-write mode.
        self.assertEqual(parent_orig["data"]["collections"], ["COLA0001"])
        self.assertEqual(fetched_parent["data"]["collections"], ["COLA0001"])
        self.assertEqual(standalone_orig["data"]["collections"], ["COLA0001"])
        # Cache maps hold new copies with updated collections and versions.
        self.assertIsNot(parent_items_by_key["PAR00001"], parent_orig)
        self.assertEqual(parent_items_by_key["PAR00001"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(parent_items_by_key["PAR00001"]["version"], 5)
        self.assertIsNot(parent_items_by_key["PAR00002"], fetched_parent)
        self.assertEqual(parent_items_by_key["PAR00002"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(parent_items_by_key["PAR00002"]["version"], 7)
        self.assertIn("STD00001", updated_standalone)
        self.assertIsNot(updated_standalone["STD00001"], standalone_orig)
        self.assertEqual(updated_standalone["STD00001"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(updated_standalone["STD00001"]["version"], 4)

    def test_execute_collection_alignment_batch_412_retry_trash_unchanged_and_failures(self):
        collection_by_key = {
            "COLA0001": {"relative_path": "FolderA"},
            "COLB0002": {"relative_path": "FolderB"},
        }
        # Local cached versions (version 4)
        parent_retry = {
            "key": "PARRETRY",
            "version": 4,
            "data": {"key": "PARRETRY", "version": 4, "collections": ["COLA0001"]},
        }
        parent_trashed = {
            "key": "PARTRASH",
            "version": 4,
            "data": {"key": "PARTRASH", "version": 4, "collections": ["COLA0001"]},
        }
        parent_unchanged = {
            "key": "PARUNCHG",
            "version": 4,
            "data": {"key": "PARUNCHG", "version": 4, "collections": ["COLA0001"]},
        }
        parent_reject = {
            "key": "PARREJCT",
            "version": 4,
            "data": {"key": "PARREJCT", "version": 4, "collections": ["COLA0001"]},
        }

        # Server-side versions already moved ahead to trigger HTTP 412 on batch write
        server_retry = {
            "key": "PARRETRY",
            "version": 9,
            "data": {"key": "PARRETRY", "version": 9, "collections": ["COLA0001", "UNMANAGED"]},
        }
        server_trashed = {
            "key": "PARTRASH",
            "version": 9,
            "data": {"key": "PARTRASH", "version": 9, "deleted": 1, "collections": ["COLA0001"]},
        }
        server_unchanged = {
            "key": "PARUNCHG",
            "version": 9,
            "data": {"key": "PARUNCHG", "version": 9, "collections": ["COLB0002"]},
        }

        zot = BatchCountingZotero(
            [server_retry, server_trashed, server_unchanged, parent_reject],
            reject_keys={"PARREJCT"},
        )
        parent_items_by_key = {
            "PARRETRY": parent_retry,
            "PARTRASH": parent_trashed,
            "PARUNCHG": parent_unchanged,
            "PARREJCT": parent_reject,
        }

        pending = [
            {
                "key": key,
                "payload": {"key": key, "version": 4, "collections": ["COLB0002"]},
                "item": parent_items_by_key[key],
                "fetched_item": parent_items_by_key[key],
                "is_parent": True,
                "drive_collection_key": "COLB0002",
                "current_collections": ["COLA0001"],
                "new_collections": ["COLB0002"],
            }
            for key in ("PARRETRY", "PARTRASH", "PARUNCHG", "PARREJCT")
        ]

        logged_events = []
        with (
            patch.object(
                zsync,
                "log_event",
                side_effect=lambda code, *args, **kwargs: logged_events.append((code, kwargs.get("subject"))),
            ),
            self.assertLogs(level="DEBUG") as captured_logs,
        ):
            updated_standalone, changed_entries = zsync._execute_collection_alignment_batch(
                zot,
                pending,
                collection_by_key,
                parent_items_by_key,
                mutate_items=False,
            )

        self.assertEqual(updated_standalone, {})
        # Only PARRETRY actually mutated on the server; PARUNCHG was unchanged, PARTRASH and PARREJCT failed.
        self.assertEqual([e["key"] for e in changed_entries], ["PARRETRY"])
        self.assertEqual(changed_entries[0]["current_collections"], ["COLA0001", "UNMANAGED"])
        self.assertEqual(changed_entries[0]["new_collections"], ["UNMANAGED", "COLB0002"])

        # Only PARRETRY triggered a single-item retry write; PARTRASH and PARUNCHG did not.
        self.assertEqual(len(zot.update_items_calls), 1)
        self.assertEqual(zot.item_calls, ["PARRETRY", "PARTRASH", "PARUNCHG"])
        self.assertEqual([c["key"] for c in zot.update_item_calls], ["PARRETRY"])

        # Cache updated for PARRETRY and PARUNCHG (with fresh server state), unchanged for PARTRASH and PARREJCT.
        self.assertEqual(parent_items_by_key["PARRETRY"]["data"]["collections"], ["UNMANAGED", "COLB0002"])
        self.assertEqual(parent_items_by_key["PARRETRY"]["version"], 10)
        self.assertEqual(parent_items_by_key["PARUNCHG"]["data"]["collections"], ["COLB0002"])
        self.assertEqual(parent_items_by_key["PARUNCHG"]["version"], 9)
        self.assertIs(parent_items_by_key["PARTRASH"], parent_trashed)
        self.assertIs(parent_items_by_key["PARREJCT"], parent_reject)

        # ZSW-COLL-001 logged for both PARTRASH (cancelled on trash) and PARREJCT (rejected).
        self.assertIn(("ZSW-COLL-001", "PARTRASH"), logged_events)
        self.assertIn(("ZSW-COLL-001", "PARREJCT"), logged_events)
        self.assertNotIn(("ZSW-COLL-001", "PARRETRY"), logged_events)
        self.assertNotIn(("ZSW-COLL-001", "PARUNCHG"), logged_events)

        # Trash debug log emitted for PARTRASH; [COLLECTION] info log emitted only for PARRETRY.
        self.assertTrue(
            any("[COLLECTION] Item PARTRASH is in trash; collection not aligned." in msg for msg in captured_logs.output)
        )
        self.assertTrue(
            any(
                "[COLLECTION] Item PARRETRY now follows drive collection COLB0002 "
                "(before=['COLA0001', 'UNMANAGED'], after=['UNMANAGED', 'COLB0002'])." in msg
                for msg in captured_logs.output
            )
        )
        self.assertFalse(
            any("[COLLECTION] Item PARUNCHG now follows drive collection" in msg for msg in captured_logs.output)
        )


if __name__ == "__main__":
    unittest.main()
