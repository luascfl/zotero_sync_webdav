"""Sincronização bidirecional pasta do drive <> coleção Zotero, com Zotero falso e pastas temporárias."""

import importlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_TEMP = tempfile.TemporaryDirectory()
_TARGET = Path(_TEMP.name) / "target"
_TARGET.mkdir()
_ENV = Path(_TEMP.name) / "zotero_sync.env"
_ENV.write_text(
    "ZOTERO_LIBRARY_ID=1\nZOTERO_LIBRARY_TYPE=user\nZOTERO_API_KEY=dummy\n"
    f"ZOTERO_SYNC_TARGET_FOLDER={_TARGET}\n",
    encoding="utf-8",
)
os.environ["ZOTERO_ENV_FILE"] = str(_ENV)
zsync = importlib.import_module("zotero_sync_webdav")


def make_collection(key, name, parent=None, version=1):
    return {"key": key, "version": version, "data": {
        "key": key, "version": version, "name": name, "parentCollection": parent or False,
    }}


class FakeZotero:
    def __init__(self, nonempty=(), update_status=204, delete_status=204):
        self.nonempty = set(nonempty)
        self.update_status = update_status
        self.delete_status = delete_status
        self.updated = []
        self.deleted = []

    def collection_items(self, key, limit=1):
        return [{"key": "ITEM"}] if key in self.nonempty else []

    def update_collection(self, payload):
        self.updated.append(payload)
        return SimpleNamespace(status_code=self.update_status)

    def delete_collection(self, payload):
        self.deleted.append(payload)
        return SimpleNamespace(status_code=self.delete_status)


def new_stats():
    return {name: 0 for name in (
        "folder_sync_drive_renames", "folder_sync_collection_renames",
        "folder_sync_collection_deletes", "folder_sync_conflicts", "folder_sync_errors",
    )}


class FolderSyncCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "vault"
        self.root.mkdir()
        audit = Path(self.tmp.name) / "audit.jsonl"
        patcher = mock.patch.object(zsync, "DUPLICATE_ACTIONS_LOG", str(audit))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.audit = audit
        patcher = mock.patch.dict(zsync.HASH_CACHE, {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(zsync, "fetch_zotero_collections")
        self.fetch = patcher.start()
        self.addCleanup(patcher.stop)

    def pdf(self, rel, content=b"x"):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def ledger(self, mapping):
        (self.root / ".zotero_folders.json").write_text(json.dumps(mapping), encoding="utf-8")

    def plan(self, collections, ledger, names=None):
        by_key, _children, path_to_key = zsync.build_collection_path_model(collections)
        return zsync.plan_collection_folder_actions(by_key, ledger, self.root, names or {}, path_to_key)

    def audit_actions(self):
        if not self.audit.exists():
            return []
        return [json.loads(line)["action"] for line in self.audit.read_text().splitlines()]


class ZoteroSideRenameTests(FolderSyncCase):
    def test_collection_renamed_in_zotero_renames_the_directory_and_keeps_the_hash_cache(self):
        pdf = self.pdf("Antiga/a.pdf", b"conteudo")
        old_key = zsync._normalize_cache_path(str(pdf))
        zsync.HASH_CACHE[old_key] = {"hash": "h"}
        collections = [make_collection("K1", "Nova")]
        actions = self.plan(collections, {"K1": "Antiga"})
        self.assertEqual([a["type"] for a in actions], ["rename_drive_dir"])

        stats = new_stats()
        drive_changed, collections_changed = zsync.apply_collection_folder_actions(
            FakeZotero(), actions, collections, self.root, stats)

        self.assertTrue(drive_changed)
        self.assertFalse(collections_changed)
        self.assertFalse((self.root / "Antiga").exists())
        self.assertEqual((self.root / "Nova" / "a.pdf").read_bytes(), b"conteudo")
        new_key = zsync._normalize_cache_path(str(self.root / "Nova" / "a.pdf"))
        self.assertEqual(zsync.HASH_CACHE.get(new_key), {"hash": "h"})
        self.assertNotIn(old_key, zsync.HASH_CACHE)
        self.assertEqual(stats["folder_sync_drive_renames"], 1)
        self.assertEqual(self.audit_actions(), ["folder_rename"])

    def test_renaming_a_parent_is_one_operation_and_children_follow(self):
        self.pdf("Pai/Filho/a.pdf")
        collections = [make_collection("P", "Pai Novo"), make_collection("C", "Filho", parent="P")]
        actions = self.plan(collections, {"P": "Pai", "C": "Pai/Filho"})
        self.assertEqual([(a["type"], a["old"], a["new"]) for a in actions],
                         [("rename_drive_dir", "Pai", "Pai Novo")])

        zsync.apply_collection_folder_actions(FakeZotero(), actions, collections, self.root, new_stats())
        self.assertTrue((self.root / "Pai Novo" / "Filho" / "a.pdf").exists())

    def test_existing_destination_with_files_is_a_conflict_and_nothing_moves(self):
        self.pdf("Antiga/a.pdf")
        self.pdf("Nova/b.pdf")
        collections = [make_collection("K1", "Nova")]
        stats = new_stats()
        zsync.apply_collection_folder_actions(
            FakeZotero(), self.plan(collections, {"K1": "Antiga"}), collections, self.root, stats)

        self.assertTrue((self.root / "Antiga" / "a.pdf").exists())
        self.assertTrue((self.root / "Nova" / "b.pdf").exists())
        self.assertEqual(stats["folder_sync_conflicts"], 1)

    def test_empty_destination_created_earlier_does_not_block_the_rename(self):
        self.pdf("Antiga/a.pdf")
        (self.root / "Nova").mkdir()
        collections = [make_collection("K1", "Nova")]
        zsync.apply_collection_folder_actions(
            FakeZotero(), self.plan(collections, {"K1": "Antiga"}), collections, self.root, new_stats())
        self.assertTrue((self.root / "Nova" / "a.pdf").exists())
        self.assertFalse((self.root / "Antiga").exists())

    def test_collection_deleted_in_zotero_removes_only_an_empty_directory(self):
        (self.root / "Vazia").mkdir()
        self.pdf("Cheia/a.pdf")
        actions = self.plan([], {"V": "Vazia", "C": "Cheia"})
        self.assertEqual([(a["type"], a["path"]) for a in actions], [("remove_empty_drive_dir", "Vazia")])

        zsync.apply_collection_folder_actions(FakeZotero(), actions, [], self.root, new_stats())
        self.assertFalse((self.root / "Vazia").exists())
        self.assertTrue((self.root / "Cheia" / "a.pdf").exists())


class DriveSideRenameTests(FolderSyncCase):
    def names(self, key, *files):
        return {key: {zsync.normalize_aggressive(name) for name in files}}

    def test_folder_renamed_on_drive_renames_the_collection_in_place(self):
        self.pdf("Nova/a.pdf")
        self.pdf("Nova/b.pdf")
        (self.root / "Antiga").mkdir(exist_ok=True)
        os.rmdir(self.root / "Antiga")
        collections = [make_collection("K1", "Antiga", version=7)]
        names = self.names("K1", "a.pdf", "b.pdf")
        actions = self.plan(collections, {"K1": "Antiga"}, names)
        self.assertEqual([(a["type"], a["new_name"]) for a in actions], [("rename_collection", "Nova")])

        zot = FakeZotero()
        stats = new_stats()
        _drive, collections_changed = zsync.apply_collection_folder_actions(
            zot, actions, collections, self.root, stats)

        self.assertTrue(collections_changed)
        self.assertEqual(len(zot.updated), 1)
        self.assertEqual((zot.updated[0]["key"], zot.updated[0]["name"], zot.updated[0]["version"]), ("K1", "Nova", 7))
        self.assertEqual(zot.deleted, [])
        self.assertEqual(self.audit_actions(), ["collection_rename"])

    def test_unrelated_new_folder_is_not_mistaken_for_a_rename(self):
        self.pdf("Outra/zzz.pdf")
        collections = [make_collection("K1", "Antiga")]
        actions = self.plan(collections, {"K1": "Antiga"}, self.names("K1", "a.pdf", "b.pdf"))
        self.assertEqual([a["type"] for a in actions if a["type"] == "rename_collection"], [])

    def test_folder_sharing_only_a_small_part_of_the_pdfs_is_not_a_rename(self):
        for name in ("a.pdf", "novo1.pdf", "novo2.pdf", "novo3.pdf"):
            self.pdf(f"Nova/{name}")
        collections = [make_collection("K1", "Antiga")]
        actions = self.plan(collections, {"K1": "Antiga"}, self.names("K1", "a.pdf", "b.pdf"))
        self.assertNotIn("rename_collection", [a["type"] for a in actions])

    def test_two_collections_matching_one_folder_are_a_conflict_not_a_rename(self):
        self.pdf("Nova/a.pdf")
        collections = [make_collection("K1", "Um"), make_collection("K2", "Dois")]
        names = {**self.names("K1", "a.pdf"), **self.names("K2", "a.pdf")}
        actions = self.plan(collections, {"K1": "Um", "K2": "Dois"}, names)
        self.assertEqual({a["type"] for a in actions}, {"conflict"})
        zot = FakeZotero()
        zsync.apply_collection_folder_actions(zot, actions, collections, self.root, new_stats())
        self.assertEqual(zot.updated, [])

    def test_renamed_parent_folder_renames_only_the_parent_collection(self):
        self.pdf("Novo/a.pdf")
        self.pdf("Novo/Filho/b.pdf")
        collections = [make_collection("P", "Antigo"), make_collection("C", "Filho", parent="P")]
        names = {**self.names("P", "a.pdf"), **self.names("C", "b.pdf")}
        actions = self.plan(collections, {"P": "Antigo", "C": "Antigo/Filho"}, names)
        self.assertEqual([(a["type"], a["key"]) for a in actions], [("rename_collection", "P")])

    def test_failed_api_rename_is_an_error_and_not_counted(self):
        self.pdf("Nova/a.pdf")
        collections = [make_collection("K1", "Antiga")]
        actions = self.plan(collections, {"K1": "Antiga"}, self.names("K1", "a.pdf"))
        stats = new_stats()
        zsync.apply_collection_folder_actions(
            FakeZotero(update_status=412), actions, collections, self.root, stats)
        self.assertEqual(stats["folder_sync_collection_renames"], 0)
        self.assertEqual(stats["folder_sync_errors"], 1)
        self.assertEqual(self.audit_actions(), [])

    def test_multiple_sibling_renames_cache_scans_and_normalizations_linearly(self):
        folder_count = 6
        pdfs_per_folder = 4
        collections = []
        ledger = {}
        names = {}
        expected = []
        for idx in range(folder_count):
            key = f"K{idx}"
            old_name = f"Antiga_{idx:02d}"
            new_name = f"Nova_{idx:02d}"
            collections.append(make_collection(key, old_name))
            ledger[key] = old_name
            pdf_names = [f"doc_{idx:02d}_{p:02d}.pdf" for p in range(pdfs_per_folder)]
            for pdf_name in pdf_names:
                self.pdf(f"{new_name}/{pdf_name}")
            names.update(self.names(key, *pdf_names))
            expected.append((key, old_name, new_name, new_name))

        # Include a matched sibling and a hidden directory to confirm they are skipped
        self.pdf("Mantida/keep.pdf")
        collections.append(make_collection("KKEEP", "Mantida"))
        ledger["KKEEP"] = "Mantida"
        self.pdf(".oculta/hidden.pdf")

        by_key, _children, path_to_key = zsync.build_collection_path_model(collections)
        orig_scandir = os.scandir
        orig_normalize = zsync.normalize_aggressive
        scandir_calls = 0
        normalize_calls = 0

        def counting_scandir(*args, **kwargs):
            nonlocal scandir_calls
            scandir_calls += 1
            return orig_scandir(*args, **kwargs)

        def counting_normalize(*args, **kwargs):
            nonlocal normalize_calls
            normalize_calls += 1
            return orig_normalize(*args, **kwargs)

        with (
            mock.patch.object(os, "scandir", side_effect=counting_scandir),
            mock.patch.object(zsync, "normalize_aggressive", side_effect=counting_normalize),
        ):
            actions = zsync.plan_collection_folder_actions(
                by_key, ledger, self.root, names, path_to_key
            )

        self.assertEqual(
            [(a["key"], a["old_name"], a["new_name"], a["path"]) for a in actions],
            expected,
        )
        self.assertTrue(all(a["type"] == "rename_collection" for a in actions))
        # 1 scan of parent_dir + 1 scan per unmatched sibling directory
        self.assertEqual(scandir_calls, 1 + folder_count)
        # 1 normalize_aggressive per PDF across unmatched sibling directories
        self.assertEqual(normalize_calls, folder_count * pdfs_per_folder)

    def test_unreadable_parent_dir_is_cached_and_not_rescanned(self):
        self.pdf("Pai/Nova1/a.pdf")
        collections = [
            make_collection("P", "Pai"),
            make_collection("K1", "Antiga1", parent="P"),
            make_collection("K2", "Antiga2", parent="P"),
        ]
        ledger = {"P": "Pai", "K1": "Pai/Antiga1", "K2": "Pai/Antiga2"}
        names = {**self.names("K1", "a.pdf"), **self.names("K2", "b.pdf")}
        by_key, _children, path_to_key = zsync.build_collection_path_model(collections)

        parent_path = str(self.root / "Pai")
        orig_scandir = os.scandir
        parent_scans = 0

        def failing_parent_scandir(path="."):
            nonlocal parent_scans
            if os.fspath(path) == parent_path:
                parent_scans += 1
                raise OSError("permission denied")
            return orig_scandir(path)

        with mock.patch.object(os, "scandir", side_effect=failing_parent_scandir):
            actions = zsync.plan_collection_folder_actions(
                by_key, ledger, self.root, names, path_to_key
            )

        self.assertEqual(actions, [])
        self.assertEqual(parent_scans, 1)

    def test_unreadable_sibling_dir_does_not_abort_other_siblings(self):
        self.pdf("Quebrada/x.pdf")
        self.pdf("Nova/a.pdf")
        collections = [make_collection("K1", "Antiga")]
        ledger = {"K1": "Antiga"}
        names = self.names("K1", "a.pdf")
        by_key, _children, path_to_key = zsync.build_collection_path_model(collections)

        broken_path = str(self.root / "Quebrada")
        orig_scandir = os.scandir

        def failing_sibling_scandir(path="."):
            if os.fspath(path) == broken_path:
                raise OSError("permission denied")
            return orig_scandir(path)

        with mock.patch.object(os, "scandir", side_effect=failing_sibling_scandir):
            actions = zsync.plan_collection_folder_actions(
                by_key, ledger, self.root, names, path_to_key
            )

        self.assertEqual(
            [(a["type"], a["key"], a["new_name"], a["path"]) for a in actions],
            [("rename_collection", "K1", "Nova", "Nova")],
        )


class DeletionTests(FolderSyncCase):
    def delete_actions(self, collections, ledger, names=None):
        return [a for a in self.plan(collections, ledger, names) if a["type"] == "delete_empty_collection"]

    def test_vanished_folder_deletes_an_empty_childless_collection(self):
        collections = [make_collection("K1", "Sumiu", version=4)]
        actions = self.delete_actions(collections, {"K1": "Sumiu"})
        self.assertEqual([a["key"] for a in actions], ["K1"])
        zot = FakeZotero()
        stats = new_stats()
        zsync.apply_collection_folder_actions(zot, actions, collections, self.root, stats)
        self.assertEqual(zot.deleted, [{"key": "K1", "version": 4}])
        self.assertEqual(self.audit_actions(), ["collection_delete"])

    def test_collection_with_items_is_never_deleted_when_its_folder_vanishes(self):
        collections = [make_collection("K1", "Sumiu")]
        self.assertEqual(self.delete_actions(collections, {"K1": "Sumiu"}, {"K1": {"a.pdf"}}), [])
        # itens que não são PDF só aparecem na checagem da API
        actions = self.delete_actions(collections, {"K1": "Sumiu"})
        zot = FakeZotero(nonempty={"K1"})
        zsync.apply_collection_folder_actions(zot, actions, collections, self.root, new_stats())
        self.assertEqual(zot.deleted, [])

    def test_collection_with_children_is_kept(self):
        collections = [make_collection("P", "Pai"), make_collection("C", "Filho", parent="P")]
        (self.root / "Pai" / "Filho").mkdir(parents=True)
        os.rmdir(self.root / "Pai" / "Filho")
        os.rmdir(self.root / "Pai")
        self.assertEqual(self.delete_actions(collections, {"P": "Pai", "C": "Pai/Filho"}), [])

    def test_deletions_are_capped_per_run(self):
        collections = [make_collection(f"K{i}", f"C{i}") for i in range(zsync.MAX_COLLECTION_DELETES_PER_RUN + 3)]
        ledger = {c["key"]: c["data"]["name"] for c in collections}
        actions = self.delete_actions(collections, ledger)
        zot = FakeZotero()
        stats = new_stats()
        zsync.apply_collection_folder_actions(zot, actions, collections, self.root, stats)
        self.assertEqual(len(zot.deleted), zsync.MAX_COLLECTION_DELETES_PER_RUN)

    def test_dry_run_changes_nothing(self):
        self.pdf("Antiga/a.pdf")
        (self.root / "Vazia").mkdir()
        collections = [make_collection("K1", "Nova"), make_collection("K2", "Sumiu")]
        actions = self.plan(collections, {"K1": "Antiga", "K2": "Sumiu"})
        zot = FakeZotero()
        with mock.patch.dict(os.environ, {"ZOTERO_FOLDER_SYNC_DRY_RUN": "1"}):
            zsync.apply_collection_folder_actions(zot, actions, collections, self.root, new_stats(), dry_run=True)
        self.assertTrue((self.root / "Antiga" / "a.pdf").exists())
        self.assertEqual(zot.deleted, [])
        self.assertEqual(zot.updated, [])
        self.assertEqual(self.audit_actions(), [])


class OrchestrationTests(FolderSyncCase):
    def test_unmounted_drive_blocks_every_structural_action(self):
        collections = [make_collection("K1", "Sumiu")]
        self.ledger({"K1": "Sumiu"})  # razão lembra de uma pasta que não existe: mount vazio
        zot = FakeZotero()
        stats = new_stats()
        changed = zsync.reconcile_collection_folder_renames(zot, collections, [], {}, self.root, stats)

        self.assertFalse(changed)
        self.assertTrue(stats["folder_sync_blocked"])
        self.assertEqual(zot.deleted, [])
        self.assertFalse(zsync.write_folder_ledger_if_clean(self.root, {"K1": {"relative_path": "x"}}, stats))
        self.assertEqual(json.loads((self.root / ".zotero_folders.json").read_text()), {"K1": "Sumiu"})

    def test_first_run_without_ledger_changes_nothing_and_writes_it_at_the_end(self):
        self.pdf("Algo/a.pdf")
        collections = [make_collection("K1", "Algo")]
        zot = FakeZotero()
        stats = new_stats()
        self.assertFalse(zsync.reconcile_collection_folder_renames(zot, collections, [], {}, self.root, stats))
        by_key, _c, _p = zsync.build_collection_path_model(collections)
        self.assertTrue(zsync.write_folder_ledger_if_clean(self.root, by_key, stats))
        self.assertEqual(json.loads((self.root / ".zotero_folders.json").read_text()), {"K1": "Algo"})

    def _rename_scenario(self):
        self.pdf("Nova/a.pdf")
        collections = [make_collection("K1", "Antiga")]
        attachment = {"key": "A1", "data": {
            "key": "A1", "itemType": "attachment", "filename": "a.pdf",
            "contentType": "application/pdf", "collections": ["K1"],
        }}
        return collections, [attachment]

    def test_ledger_older_than_the_limit_is_only_renewed_never_acted_on(self):
        self.ledger({"K1": "Antiga", "K2": "Fica"})
        self.pdf("Fica/z.pdf")
        collections, attachments = self._rename_scenario()
        old = zsync.time.time() - 30 * 86400
        os.utime(self.root / ".zotero_folders.json", (old, old))
        zot = FakeZotero()
        self.assertFalse(zsync.reconcile_collection_folder_renames(
            zot, collections, attachments, {}, self.root, new_stats()))
        self.assertEqual(zot.updated, [])

    def test_ledger_within_the_limit_still_drives_the_rename(self):
        self.ledger({"K1": "Antiga", "K2": "Fica"})
        self.pdf("Fica/z.pdf")
        collections, attachments = self._rename_scenario()
        zot = FakeZotero()
        self.assertTrue(zsync.reconcile_collection_folder_renames(
            zot, collections, attachments, {}, self.root, new_stats()))
        self.assertEqual([p["name"] for p in zot.updated], ["Nova"])

    def test_age_limit_can_be_tuned_by_environment(self):
        with mock.patch.dict(os.environ, {"ZOTERO_FOLDER_LEDGER_MAX_AGE_DAYS": "3"}):
            self.assertEqual(zsync.folder_ledger_max_age_days(), 3)
        with mock.patch.dict(os.environ, {"ZOTERO_FOLDER_LEDGER_MAX_AGE_DAYS": "lixo"}):
            self.assertEqual(zsync.folder_ledger_max_age_days(), 14)

    def test_ledger_is_not_rewritten_after_a_structural_error(self):
        self.ledger({"K1": "Velho"})
        stats = new_stats()
        stats["folder_sync_errors"] = 1
        self.assertFalse(zsync.write_folder_ledger_if_clean(self.root, {"K1": {"relative_path": "Novo"}}, stats))
        self.assertEqual(json.loads((self.root / ".zotero_folders.json").read_text()), {"K1": "Velho"})

    def test_full_step_renames_a_drive_folder_and_asks_for_a_refetch(self):
        self.pdf("Nova/a.pdf")
        self.ledger({"K1": "Antiga", "K2": "Fica"})
        self.pdf("Fica/z.pdf")
        collections = [make_collection("K1", "Antiga"), make_collection("K2", "Fica")]
        attachment = {"key": "A1", "data": {
            "key": "A1", "itemType": "attachment", "filename": "a.pdf",
            "contentType": "application/pdf", "collections": ["K1"],
        }}
        zot = FakeZotero()
        stats = new_stats()
        changed = zsync.reconcile_collection_folder_renames(zot, collections, [attachment], {}, self.root, stats)
        self.assertTrue(changed)
        self.assertEqual([p["name"] for p in zot.updated], ["Nova"])

    def test_corrupt_ledger_is_treated_as_absent(self):
        (self.root / ".zotero_folders.json").write_text("{nao e json", encoding="utf-8")
        self.assertEqual(zsync.load_folder_ledger(self.root), {})


class TrashedItemTests(FolderSyncCase):
    def test_item_in_the_zotero_trash_is_not_realigned_to_a_collection(self):
        class Zot(FakeZotero):
            def __init__(self):
                super().__init__()
                self.items_updated = []

            def item(self, key):
                return {"data": {"key": key, "version": 9, "deleted": 1, "collections": ["OLD"]}}

            def update_item(self, payload):
                self.items_updated.append(payload)

        zot = Zot()
        pending: dict[str, dict] = {}
        queued = zsync._queue_loop_collection_update(
            pending, zot, "ITEM", "NEW", {"OLD": {}, "NEW": {}})
        self.assertIsNone(queued)
        self.assertEqual(pending, {})
        self.assertEqual(zot.items_updated, [])


class MoveEvidenceTests(FolderSyncCase):
    def test_reconcile_records_old_to_new_evidence_and_merge_then_drains_the_old_collection(self):
        class Zot(FakeZotero):
            def item(self, key):
                return {"data": {"key": key, "version": 3, "collections": ["OLD"]}}

            def update_item(self, item):
                pass

        self.pdf("Nova/Doc - Silva 2024.pdf", b"same")
        (self.root / "Antiga").mkdir()
        local = Path(self.tmp.name) / "local.pdf"
        local.write_bytes(b"same")
        parent = {"key": "P1", "data": {
            "key": "P1", "itemType": "journalArticle", "title": "Doc", "date": "2024",
            "creators": [{"creatorType": "author", "lastName": "Silva"}], "collections": ["OLD"],
        }}
        attachment = {"key": "A1", "data": {
            "key": "A1", "itemType": "attachment", "parentItem": "P1",
            "filename": "Doc - Silva 2024.pdf", "contentType": "application/pdf",
        }}
        collections = [make_collection("OLD", "Antiga", version=5), make_collection("NEW", "Nova", version=2)]
        by_key, _c, path_to_key = zsync.build_collection_path_model(collections)
        name = zsync.normalize_filename("Doc - Silva 2024.pdf")
        aggressive = zsync.normalize_aggressive("Doc - Silva 2024.pdf")
        pdf = str(self.root / "Nova" / "Doc - Silva 2024.pdf")
        evidence, stats = {}, {}
        zot = Zot()

        with mock.patch.object(zsync, "TARGET_FOLDER", str(self.root)):
            zsync.reconcile_drive_collection_paths(
                zot, [attachment], {"P1": parent}, by_key, path_to_key,
                {name: pdf}, {aggressive: pdf}, {"A1": str(local)}, stats, set(), evidence)
        self.assertEqual(evidence, {("OLD", "NEW"): {"P1"}})

        stats.update({"folder_sync_collection_deletes": 0})
        self.assertTrue(zsync.prune_superseded_collections(zot, collections, self.root, evidence, stats))
        self.assertEqual(zot.deleted, [{"key": "OLD", "version": 5}])
        self.assertFalse((self.root / "Antiga").exists())
        self.assertTrue((self.root / "Nova" / "Doc - Silva 2024.pdf").exists())

    def test_reconcile_skips_hashing_for_aligned_unmapped_and_ambiguous_pdfs(self):
        class NoWriteZotero(FakeZotero):
            def item(self, key):
                raise AssertionError("Zotero API should not be queried for skipped items")

            def update_item(self, item):
                raise AssertionError("Zotero API should not be updated for skipped items")

        aligned_pdf = self.pdf("Nova/Aligned - Silva 2024.pdf", b"aligned")
        unmapped_pdf = self.pdf("SemColecao/Unmapped - Silva 2024.pdf", b"unmapped")
        ambiguous_pdf = self.pdf("Nova/Ambiguous - Silva 2024.pdf", b"ambiguous")

        local_aligned = Path(self.tmp.name) / "local_aligned.pdf"
        local_unmapped = Path(self.tmp.name) / "local_unmapped.pdf"
        local_ambiguous = Path(self.tmp.name) / "local_ambiguous.pdf"
        local_missing_drive = Path(self.tmp.name) / "local_missing_drive.pdf"
        for p, payload in (
            (local_aligned, b"aligned"),
            (local_unmapped, b"unmapped"),
            (local_ambiguous, b"ambiguous"),
            (local_missing_drive, b"missing"),
        ):
            p.write_bytes(payload)

        parents = {
            "P_ALIGNED": {"key": "P_ALIGNED", "data": {
                "key": "P_ALIGNED", "itemType": "journalArticle", "title": "Aligned", "date": "2024",
                "creators": [{"creatorType": "author", "lastName": "Silva"}], "collections": ["NEW"],
            }},
            "P_UNMAPPED": {"key": "P_UNMAPPED", "data": {
                "key": "P_UNMAPPED", "itemType": "journalArticle", "title": "Unmapped", "date": "2024",
                "creators": [{"creatorType": "author", "lastName": "Silva"}], "collections": ["OLD"],
            }},
            "P_AMBIG": {"key": "P_AMBIG", "data": {
                "key": "P_AMBIG", "itemType": "journalArticle", "title": "Ambiguous", "date": "2024",
                "creators": [{"creatorType": "author", "lastName": "Silva"}], "collections": ["OLD"],
            }},
            "P_MISSING": {"key": "P_MISSING", "data": {
                "key": "P_MISSING", "itemType": "journalArticle", "title": "Missing", "date": "2024",
                "creators": [{"creatorType": "author", "lastName": "Silva"}], "collections": ["OLD"],
            }},
        }
        attachments = [
            {"key": "A_ALIGNED", "data": {
                "key": "A_ALIGNED", "itemType": "attachment", "parentItem": "P_ALIGNED",
                "filename": "Aligned - Silva 2024.pdf", "contentType": "application/pdf",
            }},
            {"key": "A_UNMAPPED", "data": {
                "key": "A_UNMAPPED", "itemType": "attachment", "parentItem": "P_UNMAPPED",
                "filename": "Unmapped - Silva 2024.pdf", "contentType": "application/pdf",
            }},
            {"key": "A_AMBIG", "data": {
                "key": "A_AMBIG", "itemType": "attachment", "parentItem": "P_AMBIG",
                "filename": "Ambiguous - Silva 2024.pdf", "contentType": "application/pdf",
            }},
            {"key": "A_MISSING", "data": {
                "key": "A_MISSING", "itemType": "attachment", "parentItem": "P_MISSING",
                "filename": "Missing - Silva 2024.pdf", "contentType": "application/pdf",
            }},
        ]
        collections = [make_collection("OLD", "Antiga", version=5), make_collection("NEW", "Nova", version=2)]
        by_key, _c, path_to_key = zsync.build_collection_path_model(collections)
        drive_name_index = {
            zsync.normalize_filename("Aligned - Silva 2024.pdf"): str(aligned_pdf),
            zsync.normalize_filename("Unmapped - Silva 2024.pdf"): str(unmapped_pdf),
            zsync.normalize_filename("Ambiguous - Silva 2024.pdf"): str(ambiguous_pdf),
        }
        drive_aggressive_index = {
            zsync.normalize_aggressive("Aligned - Silva 2024.pdf"): str(aligned_pdf),
            zsync.normalize_aggressive("Unmapped - Silva 2024.pdf"): str(unmapped_pdf),
            zsync.normalize_aggressive("Ambiguous - Silva 2024.pdf"): str(ambiguous_pdf),
        }
        ambiguous_names = {zsync.normalize_aggressive("Ambiguous - Silva 2024.pdf")}
        key_to_path = {
            "A_ALIGNED": str(local_aligned),
            "A_UNMAPPED": str(local_unmapped),
            "A_AMBIG": str(local_ambiguous),
            "A_MISSING": str(local_missing_drive),
        }
        stats, evidence = {}, {}

        with (
            mock.patch.object(zsync, "TARGET_FOLDER", str(self.root)),
            mock.patch.object(zsync, "compute_sha256", wraps=zsync.compute_sha256) as mock_hash,
            mock.patch.object(zsync.os.path, "exists", wraps=zsync.os.path.exists) as mock_exists,
        ):
            zsync.reconcile_drive_collection_paths(
                NoWriteZotero(), attachments, parents, by_key, path_to_key,
                drive_name_index, drive_aggressive_index, key_to_path,
                stats, ambiguous_names, evidence,
            )

        self.assertEqual(mock_hash.call_count, 0)
        self.assertEqual(mock_exists.call_count, 0)
        self.assertEqual(stats.get("drive_authoritative_collection_updates", 0), 0)
        self.assertEqual(evidence, {})

    def test_reconcile_skips_deleted_candidate_before_hashing_and_rejects_mismatched_bytes(self):
        class NoWriteZotero(FakeZotero):
            def item(self, key):
                raise AssertionError("Zotero API should not be queried when files are missing or mismatched")

            def update_item(self, item):
                raise AssertionError("Zotero API should not be updated when files are missing or mismatched")

        mismatched_pdf = self.pdf("Nova/Different - Silva 2024.pdf", b"drive-bytes")
        deleted_pdf_path = str(self.root / "Nova" / "Deleted - Silva 2024.pdf")
        local_diff = Path(self.tmp.name) / "local_diff.pdf"
        local_diff.write_bytes(b"local-bytes")
        local_deleted = Path(self.tmp.name) / "local_deleted.pdf"
        local_deleted.write_bytes(b"local-bytes")

        parents = {
            "P_DIFF": {"key": "P_DIFF", "data": {
                "key": "P_DIFF", "itemType": "journalArticle", "title": "Different", "date": "2024",
                "creators": [{"creatorType": "author", "lastName": "Silva"}], "collections": ["OLD"],
            }},
            "P_DEL": {"key": "P_DEL", "data": {
                "key": "P_DEL", "itemType": "journalArticle", "title": "Deleted", "date": "2024",
                "creators": [{"creatorType": "author", "lastName": "Silva"}], "collections": ["OLD"],
            }},
        }
        attachments = [
            {"key": "A_DIFF", "data": {
                "key": "A_DIFF", "itemType": "attachment", "parentItem": "P_DIFF",
                "filename": "Different - Silva 2024.pdf", "contentType": "application/pdf",
            }},
            {"key": "A_DEL", "data": {
                "key": "A_DEL", "itemType": "attachment", "parentItem": "P_DEL",
                "filename": "Deleted - Silva 2024.pdf", "contentType": "application/pdf",
            }},
        ]
        collections = [make_collection("OLD", "Antiga", version=5), make_collection("NEW", "Nova", version=2)]
        by_key, _c, path_to_key = zsync.build_collection_path_model(collections)
        drive_name_index = {
            zsync.normalize_filename("Different - Silva 2024.pdf"): str(mismatched_pdf),
            zsync.normalize_filename("Deleted - Silva 2024.pdf"): deleted_pdf_path,
        }
        drive_aggressive_index = {
            zsync.normalize_aggressive("Different - Silva 2024.pdf"): str(mismatched_pdf),
            zsync.normalize_aggressive("Deleted - Silva 2024.pdf"): deleted_pdf_path,
        }
        key_to_path = {
            "A_DIFF": str(local_diff),
            "A_DEL": str(local_deleted),
        }
        stats, evidence = {}, {}

        with (
            mock.patch.object(zsync, "TARGET_FOLDER", str(self.root)),
            mock.patch.object(zsync, "compute_sha256", wraps=zsync.compute_sha256) as mock_hash,
        ):
            zsync.reconcile_drive_collection_paths(
                NoWriteZotero(), attachments, parents, by_key, path_to_key,
                drive_name_index, drive_aggressive_index, key_to_path,
                stats, set(), evidence,
            )

        # Only A_DIFF should be hashed (local + drive); A_DEL should skip on os.path.exists without hashing either path
        self.assertEqual(mock_hash.call_count, 2)
        self.assertEqual(stats.get("drive_authoritative_collection_updates", 0), 0)
        self.assertEqual(parents["P_DIFF"]["data"]["collections"], ["OLD"])
        self.assertEqual(evidence, {})

    def test_prune_does_nothing_while_the_run_is_blocked(self):
        zot = FakeZotero()
        stats = {"folder_sync_blocked": True}
        self.assertFalse(zsync.prune_superseded_collections(
            zot, [make_collection("OLD", "A")], self.root, {("OLD", "NEW"): {"X"}}, stats))
        self.assertEqual(zot.deleted, [])


class LedgerPathContainmentTests(FolderSyncCase):
    def test_vault_dir_accepts_normal_nested_relative_paths(self):
        resolved = zsync._vault_dir(self.root, "Area/Subcollection")
        self.assertEqual(resolved, os.path.join(str(self.root), "Area", "Subcollection"))

    def test_vault_dir_rejects_traversal_absolute_backslash_windows_and_dot_paths(self):
        invalid_paths = [
            "",
            ".",
            "..",
            "../outside",
            "Area/../outside",
            "Area/..",
            "./Area",
            "Area/.",
            "Area//Sub",
            "Area/",
            "/etc/passwd",
            "/tmp/outside",
            r"Area\Sub",
            r"..\outside",
            "C:/outside",
            "C:outside",
            "d:relative",
            "Area\x00Sub",
        ]
        for bad in invalid_paths:
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    zsync._vault_dir(self.root, bad)

    def test_vault_dir_rejects_symlinks_escaping_or_aliasing_drive_root(self):
        outside = Path(self.tmp.name) / "outside_target"
        outside.mkdir()
        escape_link = self.root / "escape_link"
        escape_link.symlink_to(outside)
        self_link = self.root / "self_link"
        self_link.symlink_to(self.root)

        with self.assertRaises(ValueError):
            zsync._vault_dir(self.root, "escape_link")
        with self.assertRaises(ValueError):
            zsync._vault_dir(self.root, "escape_link/new_child")
        with self.assertRaises(ValueError):
            zsync._vault_dir(self.root, "self_link")

    def test_load_folder_ledger_filters_invalid_and_symlink_entries_with_warnings(self):
        outside = Path(self.tmp.name) / "outside_dir"
        outside.mkdir()
        (self.root / "escape_link").symlink_to(outside)
        self.ledger({
            "GOOD": "Area/Subcollection",
            "TRAV": "../outside_dir",
            "ABS": "/tmp/outside",
            "BACK": r"Area\Sub",
            "WIN": "C:/outside",
            "DOT": "./Area",
            "EMPTY": "",
            "SYM": "escape_link",
        })
        with self.assertLogs(level="WARNING") as logs:
            loaded = zsync.load_folder_ledger(self.root)
        self.assertEqual(loaded, {"GOOD": "Area/Subcollection"})
        self.assertGreaterEqual(len(logs.output), 7)

    def test_load_folder_ledger_returns_empty_when_all_entries_are_invalid(self):
        self.ledger({"K1": "../outside", "K2": "/abs/path"})
        with self.assertLogs(level="WARNING"):
            self.assertEqual(zsync.load_folder_ledger(self.root), {})

    def test_drive_ledger_is_healthy_skips_unsafe_paths(self):
        outside = Path(self.tmp.name) / "outside_existing"
        outside.mkdir()
        self.assertFalse(zsync.drive_ledger_is_healthy(self.root, {"K1": "../outside_existing"}))
        (self.root / "Valid").mkdir()
        self.assertTrue(zsync.drive_ledger_is_healthy(self.root, {"K1": "../outside_existing", "K2": "Valid"}))

    def test_plan_and_apply_handle_unsafe_paths_defensively(self):
        canary_dir = Path(self.tmp.name) / "canary_outside_dir"
        canary_dir.mkdir()
        (canary_dir / "marker.txt").write_text("keep", encoding="utf-8")
        canary_empty = Path(self.tmp.name) / "canary_empty_outside"
        canary_empty.mkdir()
        (self.root / "dest_link").symlink_to(canary_dir)

        collections = [make_collection("K1", "CollectionA")]
        actions = self.plan(collections, {"K1": "../canary_outside_dir", "K2": "../canary_empty_outside"})
        self.assertEqual({a["type"] for a in actions}, {"conflict"})

        stats = new_stats()
        direct_actions = [
            {"type": "rename_drive_dir", "key": "K1", "old": "../canary_outside_dir", "new": "CollectionA"},
            {"type": "rename_drive_dir", "key": "K3", "old": "ValidSrc", "new": "dest_link/Sub"},
            {"type": "remove_empty_drive_dir", "key": "K2", "path": "../canary_empty_outside"},
        ]
        (self.root / "ValidSrc").mkdir()
        drive_changed, collections_changed = zsync.apply_collection_folder_actions(
            FakeZotero(), direct_actions, collections, self.root, stats)

        self.assertFalse(drive_changed)
        self.assertFalse(collections_changed)
        self.assertEqual(stats["folder_sync_errors"], 3)
        self.assertTrue((canary_dir / "marker.txt").is_file())
        self.assertTrue(canary_empty.exists())
        self.assertFalse((self.root / "CollectionA").exists())
        self.assertFalse((canary_dir / "Sub").exists())

    def test_reconcile_rejects_traversal_entries_and_preserves_outside_canaries(self):
        canary_dir = Path(self.tmp.name) / "canary_outside_dir"
        canary_dir.mkdir()
        (canary_dir / "marker.txt").write_text("do-not-move", encoding="utf-8")
        canary_empty = Path(self.tmp.name) / "canary_empty_outside"
        canary_empty.mkdir()

        self.ledger({"COLKEY01": "../canary_outside_dir", "COLKEY02": "../canary_empty_outside"})
        collections = [make_collection("COLKEY01", "CollectionA")]
        stats = new_stats()
        changed = zsync.reconcile_collection_folder_renames(
            FakeZotero(), collections, [], {}, self.root, stats)

        self.assertFalse(changed)
        self.assertTrue((canary_dir / "marker.txt").is_file())
        self.assertTrue(canary_empty.exists())
        self.assertFalse((self.root / "CollectionA" / "marker.txt").exists())

    def test_reconcile_rejects_symlink_entries_pointing_outside_vault(self):
        canary_dir = Path(self.tmp.name) / "canary_sym_dir"
        canary_dir.mkdir()
        (canary_dir / "marker.txt").write_text("do-not-move", encoding="utf-8")
        canary_empty = Path(self.tmp.name) / "canary_sym_empty"
        canary_empty.mkdir()
        (self.root / "sym_dir").symlink_to(canary_dir)
        (self.root / "sym_empty").symlink_to(canary_empty)
        self.pdf("Keep/a.pdf")

        self.ledger({"K1": "sym_dir", "K2": "sym_empty", "KEEP": "Keep"})
        collections = [make_collection("K1", "CollectionA"), make_collection("KEEP", "Keep")]
        stats = new_stats()
        changed = zsync.reconcile_collection_folder_renames(
            FakeZotero(), collections, [], {}, self.root, stats)

        self.assertFalse(changed)
        self.assertTrue((canary_dir / "marker.txt").is_file())
        self.assertTrue(canary_empty.exists())
        self.assertFalse((self.root / "CollectionA" / "marker.txt").exists())


class CollectionOccupancyMetaShortCircuitTests(FolderSyncCase):
    def test_delete_empty_collection_short_circuits_on_positive_num_items(self):
        class CountingZotero(FakeZotero):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.collection_item_calls = []

            def collection_items(self, key, limit=1):
                self.collection_item_calls.append((key, limit))
                return super().collection_items(key, limit=limit)

        collections = [{**make_collection("K1", "Sumiu", version=4), "meta": {"numItems": 2}}]
        actions = [{"type": "delete_empty_collection", "key": "K1"}]
        zot = CountingZotero()
        stats = new_stats()

        _drive, collections_changed = zsync.apply_collection_folder_actions(
            zot, actions, collections, self.root, stats,
        )

        self.assertFalse(collections_changed)
        self.assertEqual(zot.collection_item_calls, [])
        self.assertEqual(zot.deleted, [])
        self.assertEqual(stats["folder_sync_collection_deletes"], 0)
        self.assertEqual(stats["folder_sync_errors"], 0)

    def test_delete_empty_collection_confirms_zero_num_items_and_handles_live_items_or_errors(self):
        class CountingErrorZotero(FakeZotero):
            def __init__(self, nonempty=(), error_keys=()):
                super().__init__(nonempty=nonempty)
                self.error_keys = set(error_keys)
                self.collection_item_calls = []

            def collection_items(self, key, limit=1):
                self.collection_item_calls.append((key, limit))
                if key in self.error_keys:
                    raise RuntimeError("Zotero unavailable")
                return super().collection_items(key, limit=limit)

        collections = [
            {**make_collection("K_EMPTY", "Vazia", version=2), "meta": {"numItems": 0}},
            {**make_collection("K_STALE", "Stale", version=3), "meta": {"numItems": 0}},
            {**make_collection("K_ERR", "Erro", version=4), "meta": {"numItems": 0}},
        ]
        actions = [
            {"type": "delete_empty_collection", "key": "K_EMPTY"},
            {"type": "delete_empty_collection", "key": "K_STALE"},
            {"type": "delete_empty_collection", "key": "K_ERR"},
        ]
        zot = CountingErrorZotero(nonempty={"K_STALE"}, error_keys={"K_ERR"})
        stats = new_stats()

        _drive, collections_changed = zsync.apply_collection_folder_actions(
            zot, actions, collections, self.root, stats,
        )

        self.assertTrue(collections_changed)
        self.assertEqual(zot.collection_item_calls, [("K_EMPTY", 1), ("K_STALE", 1), ("K_ERR", 1)])
        self.assertEqual(zot.deleted, [{"key": "K_EMPTY", "version": 2}])
        self.assertEqual(stats["folder_sync_collection_deletes"], 1)
        self.assertEqual(stats["folder_sync_errors"], 1)


class Pass2ReconciliationGatingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.drive_root = os.path.join(self.tmp.name, "drive")
        self.local_root = os.path.join(self.tmp.name, "local")
        self.quarantine_root = os.path.join(self.tmp.name, "quarantine")
        os.makedirs(self.drive_root)
        os.makedirs(self.local_root)
        os.makedirs(self.quarantine_root)

    def _write(self, root, relative, content=b"%PDF-1.4 content", mtime=None):
        path = os.path.join(root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
        if mtime is not None:
            os.utime(path, (mtime, mtime))
        return path

    def _run_sync(
        self,
        attachments,
        existing_filenames,
        *,
        parents=None,
        collections=None,
        cleanup_changed=False,
        desktop_import_result=None,
        materialize_side_effect=None,
        rename_local_side_effect=None,
    ):
        from contextlib import ExitStack

        parents = parents or []
        collections = collections or []
        existing_agg = {
            zsync.normalize_aggressive(info["original"]): info
            for info in existing_filenames.values()
        }
        fake_zot = mock.MagicMock()

        patches = [
            mock.patch.object(zsync, "TARGET_FOLDER", self.drive_root),
            mock.patch.object(zsync, "LOCAL_COPY_DIR", self.local_root),
            mock.patch.object(zsync, "QUARANTINE_DIR", self.quarantine_root),
            mock.patch.object(zsync, "HASH_CACHE", {}),
            mock.patch.object(zsync, "ensure_single_instance"),
            mock.patch.object(zsync, "purge_quarantine"),
            mock.patch.object(zsync, "purge_old_logs"),
            mock.patch.object(zsync, "preflight_checks", return_value=[]),
            mock.patch.object(zsync, "publish_sync_status"),
            mock.patch.object(zsync, "preprocess_drive_duplicate_folders"),
            mock.patch.object(zsync, "check_environment_requirements"),
            mock.patch.object(zsync, "connect_zotero_client", return_value=fake_zot),
            mock.patch.object(
                zsync,
                "collect_all_attachments",
                return_value=(list(attachments), dict(existing_filenames), dict(existing_agg)),
            ),
            mock.patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
            mock.patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
            mock.patch.object(zsync, "collect_all_bibliographic_items", return_value=list(parents)),
            mock.patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
            mock.patch.object(zsync, "fetch_zotero_collections", return_value=list(collections)),
            mock.patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
            mock.patch.object(zsync, "ensure_drive_content_collections", return_value=False),
            mock.patch.object(zsync, "ensure_unified_vault_collection_directories"),
            mock.patch.object(
                zsync,
                "ensure_desktop_recognizer_available",
                return_value=desktop_import_result is not None,
            ),
            mock.patch.object(zsync, "probe_pdf_content_read", return_value=True),
            mock.patch.object(
                zsync,
                "run_safe_bibliographic_duplicate_cleanup",
                return_value=cleanup_changed,
            ),
            mock.patch.object(zsync, "clear_stale_review_duplicate_tags"),
            mock.patch.object(zsync, "prune_superseded_collections", return_value=False),
            mock.patch.object(zsync, "web_cache_enabled", return_value=False),
            mock.patch.object(zsync, "finalize_execution"),
        ]
        if desktop_import_result is not None:
            patches.append(
                mock.patch.object(
                    zsync,
                    "import_attachment_via_desktop",
                    return_value=desktop_import_result,
                )
            )
        if materialize_side_effect is not None:
            patches.append(
                mock.patch.object(
                    zsync,
                    "materialize_zotero_attachments_to_drive",
                    side_effect=materialize_side_effect,
                )
            )
        else:
            patches.append(mock.patch.object(zsync, "materialize_zotero_attachments_to_drive"))
        if rename_local_side_effect is not None:
            patches.append(
                mock.patch.object(
                    zsync,
                    "rename_local_attachment",
                    side_effect=rename_local_side_effect,
                )
            )

        with ExitStack() as stack:
            for cm in patches:
                stack.enter_context(cm)
            build_spy = stack.enter_context(
                mock.patch.object(
                    zsync,
                    "build_drive_name_path_indexes",
                    wraps=zsync.build_drive_name_path_indexes,
                )
            )
            reconcile_spy = stack.enter_context(
                mock.patch.object(zsync, "reconcile_drive_collection_paths")
            )
            zsync.run_sync_mode()
            return {
                "build_calls": build_spy.call_count,
                "reconcile_calls": reconcile_spy.call_count,
            }

    def _base_synced_fixture(self, filename="Doc.pdf", content=b"%PDF-1.4 synced"):
        self._write(self.drive_root, filename, content)
        self._write(self.local_root, f"ATT1/{filename}", content)
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": filename,
                "title": filename,
                "dateModified": "2026-01-01T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename(filename): {
                "original": filename,
                "key": "ATT1",
                "dateModified": "2026-01-01T00:00:00Z",
            }
        }
        return attachments, existing

    def test_steady_state_skips_pass2_reconciliation_and_index_rebuild(self):
        attachments, existing = self._base_synced_fixture()
        result = self._run_sync(attachments, existing)
        self.assertEqual(result["build_calls"], 1)
        self.assertEqual(result["reconcile_calls"], 1)

    def test_caso2_local_content_update_triggers_pass2_without_rebuilding_indexes(self):
        self._write(self.drive_root, "Doc.pdf", b"%PDF-1.4 drive v2")
        self._write(self.local_root, "ATT1/Doc.pdf", b"%PDF-1.4 local v1")
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "Doc.pdf",
                "title": "Doc.pdf",
                "dateModified": "2026-01-01T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename("Doc.pdf"): {
                "original": "Doc.pdf",
                "key": "ATT1",
                "dateModified": "2026-01-01T00:00:00Z",
            }
        }
        result = self._run_sync(attachments, existing)
        self.assertEqual(result["build_calls"], 1)
        self.assertEqual(result["reconcile_calls"], 2)

    def test_caso3_local_rename_triggers_pass2_without_rebuilding_indexes(self):
        content = b"%PDF-1.4 same content"
        self._write(self.drive_root, "NewDriveName.pdf", content, mtime=1800000000)
        old_local = self._write(self.local_root, "ATT1/OldZoteroName.pdf", content, mtime=1700000000)
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "OldZoteroName.pdf",
                "title": "OldZoteroName.pdf",
                "dateModified": "2020-01-01T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename("OldZoteroName.pdf"): {
                "original": "OldZoteroName.pdf",
                "key": "ATT1",
                "dateModified": "2020-01-01T00:00:00Z",
            }
        }

        def fake_rename_local(zot, key, current_path, target_name, item=None):
            new_path = os.path.join(os.path.dirname(current_path), target_name)
            os.rename(current_path, new_path)
            return new_path

        result = self._run_sync(attachments, existing, rename_local_side_effect=fake_rename_local)
        self.assertFalse(os.path.exists(old_local))
        self.assertEqual(result["build_calls"], 1)
        self.assertEqual(result["reconcile_calls"], 2)

    def test_caso4_new_attachment_import_triggers_pass2(self):
        self._write(self.drive_root, "BrandNew.pdf", b"%PDF-1.4 brand new")
        result = self._run_sync(
            attachments=[],
            existing_filenames={},
            desktop_import_result={"attachmentKey": "NEWATT1", "attachmentFilename": "BrandNew.pdf"},
        )
        self.assertEqual(result["build_calls"], 1)
        self.assertEqual(result["reconcile_calls"], 2)

    def test_caso5_missing_local_copy_creation_triggers_pass2(self):
        self._write(self.drive_root, "MissingLocal.pdf", b"%PDF-1.4 missing local")
        attachments = [{
            "key": "ATT1",
            "data": {
                "key": "ATT1",
                "itemType": "attachment",
                "contentType": "application/pdf",
                "filename": "MissingLocal.pdf",
                "title": "MissingLocal.pdf",
                "dateModified": "2026-01-01T00:00:00Z",
            },
        }]
        existing = {
            zsync.normalize_filename("MissingLocal.pdf"): {
                "original": "MissingLocal.pdf",
                "key": "ATT1",
                "dateModified": "2026-01-01T00:00:00Z",
            }
        }
        result = self._run_sync(attachments, existing)
        self.assertEqual(result["build_calls"], 1)
        self.assertEqual(result["reconcile_calls"], 2)

    def test_cleanup_changed_reloading_attachments_triggers_pass2(self):
        attachments, existing = self._base_synced_fixture()
        result = self._run_sync(attachments, existing, cleanup_changed=True)
        self.assertEqual(result["build_calls"], 1)
        self.assertEqual(result["reconcile_calls"], 2)

    def test_materialize_mutations_trigger_pass2(self):
        attachments, existing = self._base_synced_fixture()
        for stat_key in (
            "downloaded_zotero",
            "local_copies",
            "materialized_drive",
            "canonical_attachment_names",
            "renamed_local",
            "renamed_webdav",
            "pruned_drive_duplicates",
        ):
            with self.subTest(stat_key=stat_key):
                def mutate_materialize(*args, _key=stat_key, **kwargs):
                    stats = args[10]
                    stats[_key] = stats.get(_key, 0) + 1

                result = self._run_sync(
                    attachments,
                    existing,
                    materialize_side_effect=mutate_materialize,
                )
                self.assertEqual(result["build_calls"], 1)
                self.assertEqual(result["reconcile_calls"], 2)


if __name__ == "__main__":
    unittest.main()
