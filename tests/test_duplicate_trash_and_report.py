"""Tests for US-011: Zotero trash for duplicate removal and the read-only duplicates report."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import zotero_i18n as i18n
import zotero_sync_webdav as zsync


class IsolatedAuditTestCase(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        self.actions_log = os.path.join(self.work, "actions.jsonl")
        for name, value in (
            ("QUARANTINE_DIR", os.path.join(self.work, "quarantine")),
            ("DUPLICATE_ACTIONS_LOG", self.actions_log),
        ):
            patcher = patch.object(zsync, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def audit_lines(self):
        if not os.path.exists(self.actions_log):
            return []
        with open(self.actions_log, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]


class PatchItemDeletedFlagTests(unittest.TestCase):
    def make_zot(self):
        response = MagicMock()
        client = MagicMock()
        client.patch.return_value = response
        zot = SimpleNamespace(
            endpoint="https://api.zotero.org",
            library_type="users",
            library_id="42",
            client=client,
            default_headers=lambda: {"Authorization": "Bearer secret"},
        )
        return zot, client, response

    def test_sends_versioned_deleted_patch_to_the_item_endpoint(self):
        zot, client, response = self.make_zot()

        zsync.patch_item_deleted_flag(zot, "ABCD1234", 17)

        (url,), kwargs = client.patch.call_args
        self.assertEqual(url, "https://api.zotero.org/users/42/items/ABCD1234")
        self.assertEqual(kwargs["json"], {"deleted": 1})
        self.assertEqual(kwargs["headers"]["If-Unmodified-Since-Version"], "17")
        response.raise_for_status.assert_called_once()

    def test_missing_version_is_refused_before_any_request(self):
        zot, client, _ = self.make_zot()

        with self.assertRaises(ValueError):
            zsync.patch_item_deleted_flag(zot, "ABCD1234", None)

        client.patch.assert_not_called()


class MoveItemToZoteroTrashTests(IsolatedAuditTestCase):
    def make_zot(self, children, item_version=9):
        return SimpleNamespace(
            children=lambda key: children,
            item=lambda key: {"key": key, "version": item_version, "data": {"key": key}},
        )

    def test_children_are_trashed_before_the_parent_and_already_trashed_are_skipped(self):
        children = [
            {"key": "CHILD1", "version": 5, "data": {}},
            {"key": "CHILD2", "version": 6, "data": {"deleted": 1}},
        ]
        calls = []
        with patch.object(zsync, "patch_item_deleted_flag", side_effect=lambda z, k, v: calls.append((k, v))):
            result = zsync.move_item_to_zotero_trash(
                self.make_zot(children), "PARENT", action="dup", reason="r", kept_key="KEEP", title="T",
            )

        self.assertEqual(calls, [("CHILD1", 5), ("PARENT", 9)])
        self.assertEqual(result, ["CHILD1"])
        (line,) = self.audit_lines()
        self.assertEqual(line["action"], "dup")
        self.assertEqual(line["item_key"], "PARENT")
        self.assertEqual(line["kept_key"], "KEEP")
        self.assertEqual(line["children_trashed"], ["CHILD1"])

    def test_parent_failure_after_children_is_recorded_as_partial_and_propagates(self):
        children = [{"key": "CHILD1", "version": 5, "data": {}}]

        def fail_on_parent(zot, key, version):
            if key == "PARENT":
                raise RuntimeError("412 Precondition Failed")

        with patch.object(zsync, "patch_item_deleted_flag", side_effect=fail_on_parent):
            with self.assertRaises(RuntimeError):
                zsync.move_item_to_zotero_trash(
                    self.make_zot(children), "PARENT", action="dup", reason="r",
                )

        (line,) = self.audit_lines()
        self.assertEqual(line["action"], "dup_partial")
        self.assertEqual(line["children_trashed"], ["CHILD1"])

    def test_preloaded_children_and_item_with_versions_skip_api_fetches(self):
        zot = SimpleNamespace(
            children=MagicMock(side_effect=AssertionError("zot.children should not be called")),
            item=MagicMock(side_effect=AssertionError("zot.item should not be called")),
        )
        children = [
            {"key": "CHILD1", "version": 5, "data": {"key": "CHILD1", "version": 5}},
            {"key": "CHILD2", "version": 6, "data": {"key": "CHILD2", "deleted": 1}},
        ]
        item = {"key": "PARENT", "version": 9, "data": {"key": "PARENT", "version": 9}}
        calls = []
        with patch.object(zsync, "patch_item_deleted_flag", side_effect=lambda z, k, v: calls.append((k, v))):
            result = zsync.move_item_to_zotero_trash(
                zot,
                "PARENT",
                action="dup",
                reason="r",
                kept_key="KEEP",
                title="T",
                children=children,
                item=item,
            )

        self.assertEqual(calls, [("CHILD1", 5), ("PARENT", 9)])
        self.assertEqual(result, ["CHILD1"])
        zot.children.assert_not_called()
        zot.item.assert_not_called()

    def test_preloaded_item_without_version_falls_back_to_zot_item(self):
        zot = SimpleNamespace(
            children=MagicMock(side_effect=AssertionError("zot.children should not be called")),
            item=MagicMock(return_value={"key": "PARENT", "version": 12, "data": {"key": "PARENT"}}),
        )
        calls = []
        with patch.object(zsync, "patch_item_deleted_flag", side_effect=lambda z, k, v: calls.append((k, v))):
            result = zsync.move_item_to_zotero_trash(
                zot,
                "PARENT",
                action="dup",
                reason="r",
                children=[],
                item={"key": "PARENT", "data": {"key": "PARENT"}},
            )

        self.assertEqual(calls, [("PARENT", 12)])
        self.assertEqual(result, [])
        zot.children.assert_not_called()
        zot.item.assert_called_once_with("PARENT")

    def test_preloaded_children_without_version_fall_back_to_zot_children(self):
        zot = SimpleNamespace(
            children=MagicMock(return_value=[{"key": "CHILD1", "version": 7, "data": {"key": "CHILD1"}}]),
            item=MagicMock(side_effect=AssertionError("zot.item should not be called")),
        )
        calls = []
        with patch.object(zsync, "patch_item_deleted_flag", side_effect=lambda z, k, v: calls.append((k, v))):
            result = zsync.move_item_to_zotero_trash(
                zot,
                "PARENT",
                action="dup",
                reason="r",
                children=[{"key": "CHILD1", "data": {"key": "CHILD1"}}],
                item={"key": "PARENT", "version": 9, "data": {"key": "PARENT"}},
            )

        self.assertEqual(calls, [("CHILD1", 7), ("PARENT", 9)])
        self.assertEqual(result, ["CHILD1"])
        zot.children.assert_called_once_with("PARENT")
        zot.item.assert_not_called()


class ManualDuplicateRemovalTests(IsolatedAuditTestCase):
    def test_remove_duplicatas_never_permanently_deletes(self):
        class NoPermanentDeleteZotero:
            def delete_item(self, *args, **kwargs):
                raise AssertionError("exclusão permanente não é permitida")

        with patch.object(zsync, "move_item_to_zotero_trash") as trash, patch.object(zsync.time, "sleep"):
            ok, err = zsync.delete_attachment_keys(NoPermanentDeleteZotero(), ["K1", "K2"], dry_run=False)
            dry_ok, dry_err = zsync.delete_attachment_keys(NoPermanentDeleteZotero(), ["K3"], dry_run=True)

        self.assertEqual((ok, err), (2, 0))
        self.assertEqual([call.args[1] for call in trash.call_args_list], ["K1", "K2"])
        self.assertTrue(
            all(call.kwargs.get("reason") == "remove-duplicatas --apply" for call in trash.call_args_list)
        )
        self.assertEqual((dry_ok, dry_err), (1, 0))


def make_bibliographic_item(key, title, *, doi="", date_added="2025-01-01T00:00:00Z"):
    return {
        "key": key,
        "version": 1,
        "data": {
            "key": key,
            "itemType": "journalArticle",
            "title": title,
            "DOI": doi,
            "dateAdded": date_added,
            "collections": [],
            "tags": [],
            "relations": {},
        },
    }


class AutomaticBibliographicCleanupTests(IsolatedAuditTestCase):
    LONG_TITLE = "Um titulo suficientemente longo para identificar duplicata bibliografica"

    def run_cleanup(self, items, summaries):
        zot = SimpleNamespace(children=lambda key: [{"_for": key}])
        stats = {"errors": 0}
        with patch.object(zsync, "collect_all_bibliographic_items", return_value=items), \
                patch.object(zsync, "summarize_duplicate_children", side_effect=lambda children, _: summaries[children[0]["_for"]]), \
                patch.object(zsync, "move_item_to_zotero_trash") as trash, \
                patch.object(zsync, "add_review_tag_to_item", return_value=True) as tag, \
                patch.object(zsync, "merge_duplicate_metadata_into_keeper"), \
                patch.object(zsync.time, "sleep"):
            zsync.run_safe_bibliographic_duplicate_cleanup(zot, stats, {})
        return trash, tag, stats

    def test_doi_duplicate_goes_to_trash_and_title_only_duplicate_is_only_flagged(self):
        items = [
            make_bibliographic_item("DOIKEEP", "Artigo com doi " + self.LONG_TITLE, doi="10.1000/abc", date_added="2024-01-01T00:00:00Z"),
            make_bibliographic_item("DOIDUP", "Artigo com doi " + self.LONG_TITLE, doi="10.1000/abc", date_added="2025-01-01T00:00:00Z"),
            make_bibliographic_item("TITKEEP", "Sem doi " + self.LONG_TITLE, date_added="2024-01-01T00:00:00Z"),
            make_bibliographic_item("TITDUP", "Sem doi " + self.LONG_TITLE, date_added="2025-01-01T00:00:00Z"),
        ]
        keeper_with_pdf = {"pdf_hashes": {"h1"}, "pdf_filenames": ["a.pdf"]}
        summaries = {"DOIKEEP": {}, "DOIDUP": {}, "TITKEEP": keeper_with_pdf, "TITDUP": {}}

        trash, tag, stats = self.run_cleanup(items, summaries)

        self.assertEqual([call.args[1] for call in trash.call_args_list], ["DOIDUP"])
        self.assertEqual(trash.call_args.kwargs["kept_key"], "DOIKEEP")
        self.assertEqual(tag.call_count, 1)
        self.assertEqual(tag.call_args.args[1], "TITDUP")
        self.assertEqual(stats["auto_removed_bibliographic_duplicates"], 1)

    def test_group_auto_delete_block_reason_depends_only_on_identity_kind(self):
        self.assertIsNone(zsync.bibliographic_group_auto_delete_block_reason(("doi", "10.1/x")))
        self.assertIsNotNone(zsync.bibliographic_group_auto_delete_block_reason(("title+type", "x")))
        self.assertIsNotNone(zsync.bibliographic_group_auto_delete_block_reason(("title", "x")))
        self.assertIsNotNone(zsync.bibliographic_group_auto_delete_block_reason(None))

    def test_warm_library_cache_eliminates_per_item_children_and_item_fetches(self):
        pdf_path = os.path.join(self.work, "same.pdf")
        with open(pdf_path, "wb") as handle:
            handle.write(b"%PDF-1.4 identical content")

        doi_keep = make_bibliographic_item(
            "DOIKEEP", "Artigo com doi " + self.LONG_TITLE, doi="10.1000/abc", date_added="2024-01-01T00:00:00Z"
        )
        doi_dup = make_bibliographic_item(
            "DOIDUP", "Artigo com doi " + self.LONG_TITLE, doi="10.1000/abc", date_added="2025-01-01T00:00:00Z"
        )
        tit_keep = make_bibliographic_item(
            "TITKEEP", "Sem doi " + self.LONG_TITLE, date_added="2024-01-01T00:00:00Z"
        )
        tit_dup = make_bibliographic_item(
            "TITDUP", "Sem doi " + self.LONG_TITLE, date_added="2025-01-01T00:00:00Z"
        )
        att_keep = {
            "key": "ATTKEEP",
            "version": 3,
            "data": {
                "key": "ATTKEEP",
                "version": 3,
                "itemType": "attachment",
                "parentItem": "DOIKEEP",
                "filename": "same.pdf",
                "contentType": "application/pdf",
                "dateAdded": "2024-01-02T00:00:00Z",
            },
        }
        att_dup = {
            "key": "ATTDUP",
            "version": 4,
            "data": {
                "key": "ATTDUP",
                "version": 4,
                "itemType": "attachment",
                "parentItem": "DOIDUP",
                "filename": "same.pdf",
                "contentType": "application/pdf",
                "dateAdded": "2025-01-02T00:00:00Z",
            },
        }
        snapshot_items = [doi_keep, doi_dup, tit_keep, tit_dup, att_keep, att_dup]

        zot = SimpleNamespace(
            library_type="users",
            library_id="42",
            last_modified_version=lambda: 10,
            items=lambda **kwargs: snapshot_items,
            collections=lambda **kwargs: [],
            everything=lambda results: results,
            children=MagicMock(side_effect=AssertionError("zot.children should not be called with warm cache")),
            item=MagicMock(side_effect=AssertionError("zot.item should not be called with warm cache")),
        )
        snapshot_path = os.path.join(self.work, "library_snapshot.json")
        cache = zsync.ZoteroLibraryCache(zot, path=snapshot_path)
        cache.refresh()

        patched = []
        stats = {"errors": 0}
        with patch.object(zsync, "get_library_cache", return_value=cache), \
                patch.object(zsync, "patch_item_deleted_flag", side_effect=lambda z, k, v: patched.append((k, v))), \
                patch.object(zsync, "add_review_tag_to_item", return_value=True) as tag, \
                patch.object(zsync, "merge_duplicate_metadata_into_keeper"), \
                patch.object(zsync.time, "sleep"):
            changed = zsync.run_safe_bibliographic_duplicate_cleanup(
                zot, stats, {"ATTKEEP": pdf_path, "ATTDUP": pdf_path}
            )

        self.assertTrue(changed)
        self.assertEqual(stats["library_fetch_mode"], "unchanged")
        self.assertEqual(stats["auto_removed_bibliographic_duplicates"], 1)
        self.assertEqual(patched, [("ATTDUP", 4), ("DOIDUP", 1)])
        zot.children.assert_not_called()
        zot.item.assert_not_called()
        tag.assert_called_once()
        self.assertEqual(tag.call_args.args[1], "TITDUP")

    def test_cache_failure_falls_back_to_zot_children_even_with_prior_cache_mode(self):
        items = [
            make_bibliographic_item(
                "TITKEEP", "Sem doi " + self.LONG_TITLE, date_added="2024-01-01T00:00:00Z"
            ),
            make_bibliographic_item(
                "TITDUP", "Sem doi " + self.LONG_TITLE, date_added="2025-01-01T00:00:00Z"
            ),
        ]
        zot = SimpleNamespace(children=MagicMock(return_value=[]))
        # Simulate stale library_fetch_mode left over from an earlier collect_all_attachments call.
        stats = {"errors": 0, "library_fetch_mode": "unchanged"}
        with patch.object(zsync, "get_library_cache", side_effect=RuntimeError("snapshot offline")), \
                patch.object(zsync, "collect_all_bibliographic_items_full", return_value=items), \
                patch.object(zsync, "add_review_tag_to_item", return_value=True) as tag, \
                patch.object(zsync.time, "sleep"):
            changed = zsync.run_safe_bibliographic_duplicate_cleanup(zot, stats, {})

        self.assertFalse(changed)
        self.assertEqual(stats["library_fetch_mode"], "fallback")
        self.assertEqual({call.args[0] for call in zot.children.call_args_list}, {"TITKEEP", "TITDUP"})
        tag.assert_called_once()


class ClassifyDuplicateCopiesTests(unittest.TestCase):
    def test_single_owner_with_one_copy_in_its_collection_marks_the_others_as_strays(self):
        verdict = zsync.classify_duplicate_copies(
            ["Doc.pdf", "NEJ Salvador/Assessor/Doc.pdf"],
            [{"key": "I1", "title": "Doc", "collections": ["NEJ Salvador/Assessor"]}],
        )
        self.assertEqual(verdict["verdict"], "stray")
        self.assertEqual(verdict["roles"], {"Doc.pdf": "stray", "NEJ Salvador/Assessor/Doc.pdf": "keep"})

    def test_distinct_zotero_items_sharing_content_is_a_conflict(self):
        verdict = zsync.classify_duplicate_copies(
            ["A/x.pdf", "B/y.pdf"],
            [
                {"key": "I1", "title": "", "collections": ["A"]},
                {"key": "I2", "title": "", "collections": ["B"]},
            ],
        )
        self.assertEqual(verdict["verdict"], "conflict")
        self.assertEqual(set(verdict["roles"].values()), {"review"})

    def test_copies_in_two_collections_of_the_same_item_are_a_conflict(self):
        verdict = zsync.classify_duplicate_copies(
            ["A/x.pdf", "B/x.pdf"],
            [{"key": "I1", "title": "", "collections": ["A", "B"]}],
        )
        self.assertEqual(verdict["verdict"], "conflict")

    def test_no_copy_inside_an_item_collection_is_a_conflict_not_a_stray(self):
        verdict = zsync.classify_duplicate_copies(
            ["A/x.pdf", "B/x.pdf"],
            [{"key": "I1", "title": "", "collections": ["C"]}],
        )
        self.assertEqual(verdict["verdict"], "conflict")

    def test_copies_without_any_zotero_item_are_unowned(self):
        verdict = zsync.classify_duplicate_copies(["A/x.pdf", "B/x.pdf"], [])
        self.assertEqual(verdict["verdict"], "unowned")

    def test_collection_matching_ignores_case_and_normalization_differences(self):
        verdict = zsync.classify_duplicate_copies(
            ["Avaliação/x.pdf", "Outra/x.pdf"],
            [{"key": "I1", "title": "", "collections": ["avaliação"]}],
        )
        self.assertEqual(verdict["verdict"], "stray")


class BuildDuplicatesReportTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def write(self, relative, content):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
        return path

    def attachment(self, key, filename, parent):
        return {"key": key, "data": {
            "key": key, "itemType": "attachment", "filename": filename,
            "contentType": "application/pdf", "parentItem": parent, "linkMode": "imported_file",
        }}

    def test_same_content_in_two_folders_reports_the_copy_outside_the_item_collection(self):
        a = self.write("A/Doc.pdf", b"same content")
        b = self.write("B/Doc.pdf", b"same content")
        parent = make_bibliographic_item("PARENT1", "Doc title")
        parent["data"]["collections"] = ["COLA"]
        groups = zsync.build_duplicates_report(
            [a, b], self.root,
            [self.attachment("ATT1", "Doc.pdf", "PARENT1")],
            {"PARENT1": parent},
            {"COLA": {"relative_path": "A"}, "COLB": {"relative_path": "B"}},
        )

        (group,) = groups
        self.assertEqual(group["verdict"], "stray")
        self.assertEqual({c["path"]: c["role"] for c in group["copies"]}, {"A/Doc.pdf": "keep", "B/Doc.pdf": "stray"})
        self.assertTrue(os.path.exists(a) and os.path.exists(b))

    def test_same_name_with_different_content_is_a_conflict_and_unique_files_are_ignored(self):
        a = self.write("A/Doc.pdf", b"version one")
        b = self.write("B/Doc.pdf", b"version two!")
        only = self.write("A/Only.pdf", b"different")
        groups = zsync.build_duplicates_report([a, b, only], self.root, [], {}, {})

        (group,) = groups
        self.assertEqual(group["kind"], "name_collision")
        self.assertEqual(group["verdict"], "conflict")
        self.assertEqual({c["path"] for c in group["copies"]}, {"A/Doc.pdf", "B/Doc.pdf"})

    def test_same_content_with_different_names_is_found_and_reported_per_owner(self):
        a = self.write("UNEB/Plagio - Dutra.pdf", b"identical")
        b = self.write("ABNT/PLAGIO consideracoes.pdf", b"identical")
        p1 = make_bibliographic_item("P1", "T1")
        p1["data"]["collections"] = ["C1"]
        p2 = make_bibliographic_item("P2", "T2")
        p2["data"]["collections"] = ["C2"]
        groups = zsync.build_duplicates_report(
            [a, b], self.root,
            [self.attachment("A1", "Plagio - Dutra.pdf", "P1"), self.attachment("A2", "PLAGIO consideracoes.pdf", "P2")],
            {"P1": p1, "P2": p2},
            {"C1": {"relative_path": "UNEB"}, "C2": {"relative_path": "ABNT"}},
        )

        (group,) = groups
        self.assertEqual(group["verdict"], "conflict")
        self.assertEqual({owner["key"] for owner in group["owners"]}, {"P1", "P2"})
        self.assertEqual(group["reason_code"], "dup.report.reason.multiple_owners")
        self.assertEqual(group["reason_params"], {"count": 2})

    def test_duplicate_reasons_and_report_localize_in_en_and_pt_br(self):
        self.addCleanup(i18n.set_lang, None)

        cases = [
            (
                "unowned",
                ["A/x.pdf", "B/x.pdf"],
                [],
                "dup.report.reason.unowned",
                {},
                "no Zotero item references these copies",
                "nenhum item do Zotero referencia estas cópias",
            ),
            (
                "multiple_owners",
                ["A/x.pdf", "B/y.pdf"],
                [
                    {"key": "I1", "title": "", "collections": ["A"]},
                    {"key": "I2", "title": "", "collections": ["B"]},
                ],
                "dup.report.reason.multiple_owners",
                {"count": 2},
                "2 distinct Zotero items use this content",
                "2 itens distintos do Zotero usam este conteúdo",
            ),
            (
                "single_collection_keeper",
                ["Doc.pdf", "A/Doc.pdf"],
                [{"key": "I1", "title": "Doc", "collections": ["A"]}],
                "dup.report.reason.single_collection_keeper",
                {},
                "one copy is in an item collection; the others are outside its collections",
                "uma cópia está numa coleção do item; as outras estão fora das coleções dele",
            ),
            (
                "none_in_collection",
                ["A/x.pdf", "B/x.pdf"],
                [{"key": "I1", "title": "", "collections": ["C"]}],
                "dup.report.reason.none_in_collection",
                {},
                "no copy is in an item collection",
                "nenhuma cópia está numa coleção do item",
            ),
            (
                "multiple_collections",
                ["A/x.pdf", "B/x.pdf"],
                [{"key": "I1", "title": "", "collections": ["A", "B"]}],
                "dup.report.reason.multiple_collections",
                {},
                "the item has copies in more than one of its collections",
                "o item tem cópias em mais de uma das suas coleções",
            ),
        ]

        for label, copies, owners, expected_code, expected_params, expected_en, expected_pt in cases:
            with self.subTest(case=label):
                i18n.set_lang("en")
                res_en = zsync.classify_duplicate_copies(copies, owners)
                self.assertEqual(res_en["reason_code"], expected_code)
                self.assertEqual(res_en["reason_params"], expected_params)
                self.assertEqual(res_en["reason"], expected_en)

                i18n.set_lang("pt-BR")
                res_pt = zsync.classify_duplicate_copies(copies, owners)
                self.assertEqual(res_pt["reason_code"], expected_code)
                self.assertEqual(res_pt["reason_params"], expected_params)
                self.assertEqual(res_pt["reason"], expected_pt)

        # Name collision reasons: hash_failed & same_name_different_content
        a = self.write("A/Same.pdf", b"version one")
        b = self.write("B/Same.pdf", b"version two!")
        i18n.set_lang("en")
        (diff_group_en,) = zsync.build_duplicates_report([a, b], self.root, [], {}, {})
        self.assertEqual(diff_group_en["reason_code"], "dup.report.reason.same_name_different_content")
        self.assertEqual(diff_group_en["reason"], "same filename in different folders with different content")

        (hash_fail_en,) = zsync.build_duplicates_report([a, b], self.root, [], {}, {}, hash_fn=lambda _p: None)
        self.assertEqual(hash_fail_en["reason_code"], "dup.report.reason.hash_failed")
        self.assertEqual(hash_fail_en["reason"], "could not compute the hash for all copies")

        # print_duplicates_report renders from reason_code in active locale even if group was built in EN,
        # and falls back to group['reason'] when reason_code is absent.
        legacy_group = {
            "kind": "same_content",
            "sha256": "abcdef1234567890",
            "verdict": "unowned",
            "reason": "legacy fallback reason",
            "copies": [{"path": "A/Legacy.pdf", "role": "review"}],
            "owners": [],
        }
        i18n.set_lang("pt-BR")
        out_pt = io.StringIO()
        with redirect_stdout(out_pt):
            zsync.print_duplicates_report([diff_group_en, hash_fail_en, legacy_group], [])
        rendered_pt = out_pt.getvalue()
        self.assertIn("mesmo nome em pastas diferentes com conteúdo diferente", rendered_pt)
        self.assertIn("não foi possível calcular o hash de todas as cópias", rendered_pt)
        self.assertIn("legacy fallback reason", rendered_pt)

        i18n.set_lang("en")
        out_en = io.StringIO()
        with redirect_stdout(out_en):
            zsync.print_duplicates_report([diff_group_en, hash_fail_en, legacy_group], [])
        rendered_en = out_en.getvalue()
        self.assertIn("same filename in different folders with different content", rendered_en)
        self.assertIn("could not compute the hash for all copies", rendered_en)
        self.assertIn("legacy fallback reason", rendered_en)

    def test_run_duplicates_report_mode_missing_target_folder_localizes_exit(self):
        self.addCleanup(i18n.set_lang, None)
        missing_dir = os.path.join(self.root, "does_not_exist")
        with (
            patch.object(zsync, "connect_zotero_client", return_value=MagicMock()),
            patch.object(zsync, "TARGET_FOLDER", missing_dir),
        ):
            i18n.set_lang("en")
            with self.assertRaises(SystemExit) as ctx_en:
                zsync.run_duplicates_report_mode()
            self.assertEqual(str(ctx_en.exception), f"Target folder not found: {missing_dir}")

            i18n.set_lang("pt-BR")
            with self.assertRaises(SystemExit) as ctx_pt:
                zsync.run_duplicates_report_mode()
            self.assertEqual(str(ctx_pt.exception), f"Pasta de destino não encontrada: {missing_dir}")


class _BatchFakeResponse:
    def __init__(self, payload: dict):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class _BatchCapableZotero:
    """Fake Zotero client supporting 50-item batch updates (`update_items`) and batch trash (`client.post`)."""

    def __init__(
        self,
        items_by_key: dict[str, dict] | None = None,
        *,
        fail_update_keys: set[str] | None = None,
        conflict_update_keys: set[str] | None = None,
        fail_trash_keys: set[str] | None = None,
        fresh_items_by_key: dict[str, dict] | None = None,
    ):
        self.endpoint = "https://api.zotero.org"
        self.library_type = "users"
        self.library_id = "42"
        self.items_by_key = dict(items_by_key or {})
        self.fresh_items_by_key = dict(fresh_items_by_key or {})
        self.fail_update_keys = set(fail_update_keys or set())
        self.conflict_update_keys = set(conflict_update_keys or set())
        self.fail_trash_keys = set(fail_trash_keys or set())

        self.update_items_batches: list[list[dict]] = []
        self.update_item_calls: list[dict] = []
        self.post_batches: list[list[dict]] = []
        self.patch_calls: list[tuple[str, dict]] = []
        self.item_calls: list[str] = []
        self.items_query_calls: list[str] = []
        self.children_calls: list[str] = []
        self.request = None
        self.client = SimpleNamespace(post=self._post, patch=self._patch)

    def default_headers(self):
        return {"Authorization": "Bearer test"}

    def delete_item(self, *args, **kwargs):
        raise AssertionError("permanent delete_item is forbidden")

    def item(self, key: str):
        self.item_calls.append(key)
        if key in self.fresh_items_by_key:
            return self.fresh_items_by_key[key]
        if key in self.items_by_key:
            return self.items_by_key[key]
        raise KeyError(key)

    def items(self, **kwargs):
        item_key = kwargs.get("itemKey")
        if item_key:
            self.items_query_calls.append(item_key)
            keys = [k for k in item_key.split(",") if k]
            return [self.items_by_key[k] for k in keys if k in self.items_by_key]
        return list(self.items_by_key.values())

    def children(self, key: str):
        self.children_calls.append(key)
        return []

    def update_item(self, payload: dict):
        self.update_item_calls.append(dict(payload))
        key = payload.get("key")
        if key in self.fail_update_keys:
            return False
        return True

    def update_items(self, payloads: list[dict]):
        self.update_items_batches.append([dict(p) for p in payloads])
        successful = {}
        failed = {}
        for idx, payload in enumerate(payloads):
            key = payload.get("key")
            if key in self.conflict_update_keys:
                self.conflict_update_keys.remove(key)
                failed[str(idx)] = {"code": 412, "message": "Precondition Failed"}
            elif key in self.fail_update_keys:
                failed[str(idx)] = {"code": 400, "message": f"forced update failure for {key}"}
            else:
                new_version = (payload.get("version") or 1) + 1
                updated = dict(payload)
                updated["version"] = new_version
                successful[str(idx)] = {"key": key, "version": new_version, "data": updated}
        resp = _BatchFakeResponse({"successful": successful, "unchanged": {}, "failed": failed})
        self.request = resp
        return True

    def _post(self, url: str, *, headers: dict, json: list[dict]):
        assert url == "https://api.zotero.org/users/42/items"
        self.post_batches.append([dict(p) for p in json])
        successful = {}
        failed = {}
        for idx, payload in enumerate(json):
            assert payload.get("deleted") == 1
            key = payload.get("key")
            if key in self.fail_trash_keys:
                failed[str(idx)] = {"code": 400, "message": f"forced trash failure for {key}"}
            else:
                successful[str(idx)] = {"key": key, "version": (payload.get("version") or 1) + 1}
        return _BatchFakeResponse({"successful": successful, "unchanged": {}, "failed": failed})

    def _patch(self, url: str, *, headers: dict, json: dict):
        self.patch_calls.append((url, dict(json)))
        return _BatchFakeResponse({})


class BatchedDuplicateCleanupRegressionTests(IsolatedAuditTestCase):
    LONG_TITLE = "Um titulo suficientemente longo para identificar duplicata bibliografica em lote"

    def test_60_doi_duplicates_with_children_and_20_title_only_uses_bounded_batches_and_no_sleep(self):
        items = []
        children_map = {}
        summaries = {}
        for idx in range(60):
            keep_key = f"DKEEP{idx:03d}"
            dup_key = f"DDUP{idx:03d}"
            child_key = f"DCHD{idx:03d}"
            doi = f"10.1000/batch-{idx:03d}"
            title = f"Artigo DOI {idx:03d} {self.LONG_TITLE}"
            keeper = make_bibliographic_item(keep_key, title, doi=doi, date_added="2024-01-01T00:00:00Z")
            dup = make_bibliographic_item(dup_key, title, doi=doi, date_added="2025-01-01T00:00:00Z")
            dup["data"]["collections"] = [f"COL{idx:03d}"]
            dup["data"]["tags"] = [{"tag": f"tag-{idx:03d}"}]
            items.extend([keeper, dup])
            keep_child_item = {
                "key": f"KCHD{idx:03d}",
                "version": 4,
                "data": {"key": f"KCHD{idx:03d}", "version": 4, "itemType": "attachment", "parentItem": keep_key},
            }
            child_item = {
                "key": child_key,
                "version": 5,
                "data": {"key": child_key, "version": 5, "itemType": "attachment", "parentItem": dup_key},
            }
            children_map[keep_key] = [keep_child_item]
            children_map[dup_key] = [child_item]
            summaries[keep_key] = {"pdf_hashes": {f"h-{idx}"}, "pdf_filenames": [f"{idx}.pdf"]}
            summaries[dup_key] = {"pdf_hashes": {f"h-{idx}"}, "pdf_filenames": [f"{idx}.pdf"]}

        for idx in range(20):
            keep_key = f"TKEEP{idx:03d}"
            dup_key = f"TDUP{idx:03d}"
            title = f"Artigo Sem DOI {idx:03d} {self.LONG_TITLE}"
            items.append(make_bibliographic_item(keep_key, title, date_added="2024-01-01T00:00:00Z"))
            items.append(make_bibliographic_item(dup_key, title, date_added="2025-01-01T00:00:00Z"))
            children_map[keep_key] = []
            children_map[dup_key] = []
            summaries[keep_key] = {"pdf_hashes": {f"th-{idx}"}, "pdf_filenames": [f"t{idx}.pdf"]}
            summaries[dup_key] = {}

        zot = _BatchCapableZotero()
        zot.children = lambda key: children_map[key]
        stats = {"errors": 0}

        def summarize(children, _key_to_path):
            if children:
                parent_key = children[0]["data"]["parentItem"]
                return summaries[parent_key]
            return {}

        with patch.object(zsync, "collect_all_bibliographic_items", return_value=items), \
                patch.object(zsync, "summarize_duplicate_children", side_effect=summarize), \
                patch.object(zsync.time, "sleep") as sleep_mock:
            changed = zsync.run_safe_bibliographic_duplicate_cleanup(zot, stats, {})

        self.assertTrue(changed)
        # Before (serial): 60 keeper merges + 20 review tags + 60 child PATCHes + 60 parent PATCHes = 200 write requests.
        serial_baseline_writes = 60 + 20 + 60 + 60
        batched_writes = len(zot.update_items_batches) + len(zot.post_batches)
        self.assertLessEqual(len(zot.update_items_batches), 2)
        self.assertEqual(len(zot.post_batches), 4)
        self.assertLess(batched_writes, serial_baseline_writes)
        self.assertEqual(len(zot.update_item_calls), 0)
        self.assertEqual(len(zot.patch_calls), 0)
        sleep_mock.assert_not_called()

        # Verify two-phase ordering: first 2 trash batches are strictly children, last 2 are strictly parents.
        first_phase_keys = {p["key"] for batch in zot.post_batches[:2] for p in batch}
        second_phase_keys = {p["key"] for batch in zot.post_batches[2:] for p in batch}
        self.assertEqual(first_phase_keys, {f"DCHD{idx:03d}" for idx in range(60)})
        self.assertEqual(second_phase_keys, {f"DDUP{idx:03d}" for idx in range(60)})

        self.assertEqual(stats["auto_removed_bibliographic_duplicates"], 60)
        self.assertEqual(stats["merged_duplicate_metadata"], 60)
        self.assertEqual(stats["review_tags_applied"], 20)
        self.assertEqual(stats["auto_duplicate_cleanup_skipped"], 20)
        self.assertEqual(stats["errors"], 0)
        self.assertEqual(len(self.audit_lines()), 60)

    def test_three_doi_duplicates_consolidate_metadata_into_single_keeper_update(self):
        title = "Grupo com tres duplicatas " + self.LONG_TITLE
        keeper = make_bibliographic_item("KEEP1", title, doi="10.1000/multi", date_added="2024-01-01T00:00:00Z")
        keeper["data"]["collections"] = ["COL0"]
        keeper["data"]["tags"] = [{"tag": "base"}]
        keeper["data"]["relations"] = {"dc:relation": "http://example.org/base"}

        dup1 = make_bibliographic_item("DUP1", title, doi="10.1000/multi", date_added="2025-01-01T00:00:00Z")
        dup1["data"]["collections"] = ["COL1"]
        dup1["data"]["tags"] = [{"tag": "t1"}]
        dup1["data"]["relations"] = {"dc:relation": "http://example.org/r1"}

        dup2 = make_bibliographic_item("DUP2", title, doi="10.1000/multi", date_added="2025-01-02T00:00:00Z")
        dup2["data"]["collections"] = ["COL2"]
        dup2["data"]["tags"] = [{"tag": "t2"}]
        dup2["data"]["relations"] = {"dc:replaces": "http://example.org/r2"}

        dup3 = make_bibliographic_item("DUP3", title, doi="10.1000/multi", date_added="2025-01-03T00:00:00Z")
        dup3["data"]["collections"] = ["COL3"]
        dup3["data"]["tags"] = [{"tag": "t3"}]
        dup3["data"]["relations"] = {"dc:relation": "http://example.org/r3"}

        zot = _BatchCapableZotero()
        stats = {"errors": 0}
        with patch.object(zsync, "collect_all_bibliographic_items", return_value=[keeper, dup1, dup2, dup3]), \
                patch.object(zsync.time, "sleep") as sleep_mock:
            changed = zsync.run_safe_bibliographic_duplicate_cleanup(zot, stats, {})

        self.assertTrue(changed)
        sleep_mock.assert_not_called()
        self.assertEqual(len(zot.update_items_batches), 1)
        self.assertEqual(len(zot.update_items_batches[0]), 1)
        updated_keeper = zot.update_items_batches[0][0]
        self.assertEqual(updated_keeper["key"], "KEEP1")
        self.assertEqual(updated_keeper["collections"], ["COL0", "COL1", "COL2", "COL3"])
        self.assertEqual({t["tag"] for t in updated_keeper["tags"]}, {"base", "t1", "t2", "t3"})
        self.assertEqual(
            updated_keeper["relations"]["dc:relation"],
            ["http://example.org/base", "http://example.org/r1", "http://example.org/r3"],
        )
        self.assertEqual(updated_keeper["relations"]["dc:replaces"], "http://example.org/r2")
        self.assertEqual(stats["auto_removed_bibliographic_duplicates"], 3)
        self.assertEqual(stats["merged_duplicate_metadata"], 1)

    def test_keeper_update_failure_and_child_trash_failure_skip_parent_and_log_partial(self):
        # Group A: keeper update fails -> DUP_A must NOT be trashed.
        keep_a = make_bibliographic_item("KEEP_A", "Grupo A " + self.LONG_TITLE, doi="10.1000/a", date_added="2024-01-01T00:00:00Z")
        dup_a = make_bibliographic_item("DUP_A", "Grupo A " + self.LONG_TITLE, doi="10.1000/a", date_added="2025-01-01T00:00:00Z")
        dup_a["data"]["collections"] = ["COL_NEW"]

        # Group B: DUP_B has 2 children (C_B_OK succeeds, C_B_FAIL fails) -> DUP_B skipped and _partial logged.
        keep_b = make_bibliographic_item("KEEP_B", "Grupo B " + self.LONG_TITLE, doi="10.1000/b", date_added="2024-01-01T00:00:00Z")
        dup_b = make_bibliographic_item("DUP_B", "Grupo B " + self.LONG_TITLE, doi="10.1000/b", date_added="2025-01-01T00:00:00Z")

        # Group C: healthy group succeeds alongside failures.
        keep_c = make_bibliographic_item("KEEP_C", "Grupo C " + self.LONG_TITLE, doi="10.1000/c", date_added="2024-01-01T00:00:00Z")
        dup_c = make_bibliographic_item("DUP_C", "Grupo C " + self.LONG_TITLE, doi="10.1000/c", date_added="2025-01-01T00:00:00Z")

        children_map = {
            "KEEP_A": [],
            "DUP_A": [],
            "KEEP_B": [],
            "DUP_B": [
                {"key": "C_B_OK", "version": 2, "data": {"key": "C_B_OK", "version": 2}},
                {"key": "C_B_FAIL", "version": 3, "data": {"key": "C_B_FAIL", "version": 3}},
            ],
            "KEEP_C": [],
            "DUP_C": [],
        }
        zot = _BatchCapableZotero(
            fail_update_keys={"KEEP_A"},
            fail_trash_keys={"C_B_FAIL"},
        )
        zot.children = lambda key: children_map[key]
        stats = {"errors": 0}

        with patch.object(zsync, "collect_all_bibliographic_items", return_value=[keep_a, dup_a, keep_b, dup_b, keep_c, dup_c]), \
                patch.object(zsync, "summarize_duplicate_children", return_value={}), \
                patch.object(zsync.time, "sleep") as sleep_mock:
            changed = zsync.run_safe_bibliographic_duplicate_cleanup(zot, stats, {})

        self.assertTrue(changed)
        sleep_mock.assert_not_called()
        trashed_keys = [p["key"] for batch in zot.post_batches for p in batch]
        self.assertNotIn("DUP_A", trashed_keys)
        self.assertNotIn("DUP_B", trashed_keys)
        self.assertIn("DUP_C", trashed_keys)
        self.assertEqual(stats["auto_removed_bibliographic_duplicates"], 1)
        self.assertEqual(stats["errors"], 2)
        self.assertEqual(stats["auto_duplicate_cleanup_skipped"], 2)

        audit = {line["item_key"]: line for line in self.audit_lines()}
        self.assertEqual(audit["DUP_B"]["action"], "bibliographic_duplicate_trashed_partial")
        self.assertEqual(audit["DUP_B"]["children_trashed"], ["C_B_OK"])
        self.assertEqual(audit["DUP_C"]["action"], "bibliographic_duplicate_trashed")

    def test_http_412_conflict_retries_keeper_merge_and_review_tag_with_fresh_items(self):
        doi_keep = make_bibliographic_item("KEEP412", "Conflito DOI " + self.LONG_TITLE, doi="10.1000/412", date_added="2024-01-01T00:00:00Z")
        doi_dup = make_bibliographic_item("DUP412", "Conflito DOI " + self.LONG_TITLE, doi="10.1000/412", date_added="2025-01-01T00:00:00Z")
        doi_dup["data"]["collections"] = ["COL_DUP"]

        tit_keep = make_bibliographic_item("TKEEP412", "Conflito Titulo " + self.LONG_TITLE, date_added="2024-01-01T00:00:00Z")
        tit_dup = make_bibliographic_item("TDUP412", "Conflito Titulo " + self.LONG_TITLE, date_added="2025-01-01T00:00:00Z")

        fresh_keep = make_bibliographic_item("KEEP412", "Conflito DOI " + self.LONG_TITLE, doi="10.1000/412", date_added="2024-01-01T00:00:00Z")
        fresh_keep["version"] = 9
        fresh_keep["data"]["version"] = 9
        fresh_keep["data"]["collections"] = ["COL_REMOTE"]

        fresh_tit_dup = make_bibliographic_item("TDUP412", "Conflito Titulo " + self.LONG_TITLE, date_added="2025-01-01T00:00:00Z")
        fresh_tit_dup["version"] = 7
        fresh_tit_dup["data"]["version"] = 7
        fresh_tit_dup["data"]["tags"] = [{"tag": "remote-tag"}]

        zot = _BatchCapableZotero(
            conflict_update_keys={"KEEP412", "TDUP412"},
            fresh_items_by_key={"KEEP412": fresh_keep, "TDUP412": fresh_tit_dup},
        )
        stats = {"errors": 0}
        with patch.object(zsync, "collect_all_bibliographic_items", return_value=[doi_keep, doi_dup, tit_keep, tit_dup]), \
                patch.object(zsync, "summarize_duplicate_children", return_value={}), \
                patch.object(zsync.time, "sleep") as sleep_mock:
            changed = zsync.run_safe_bibliographic_duplicate_cleanup(zot, stats, {})

        self.assertTrue(changed)
        sleep_mock.assert_not_called()
        self.assertEqual(set(zot.item_calls), {"KEEP412", "TDUP412"})
        retried_by_key = {call["key"]: call for call in zot.update_item_calls}
        self.assertEqual(retried_by_key["KEEP412"]["version"], 9)
        self.assertEqual(retried_by_key["KEEP412"]["collections"], ["COL_DUP", "COL_REMOTE"])
        self.assertEqual(retried_by_key["TDUP412"]["version"], 7)
        self.assertEqual(
            {t["tag"] for t in retried_by_key["TDUP412"]["tags"]},
            {"remote-tag", zsync.REVIEW_DUPLICATE_TAG},
        )
        self.assertEqual(stats["auto_removed_bibliographic_duplicates"], 1)
        self.assertEqual(stats["review_tags_applied"], 1)
        self.assertEqual(stats["errors"], 0)

    def test_delete_attachment_keys_60_preloaded_uses_two_post_batches_and_zero_item_or_sleep_calls(self):
        keys = [f"ATT{idx:03d}" for idx in range(60)]
        items_by_key = {
            key: {"key": key, "version": idx + 1, "data": {"key": key, "version": idx + 1, "itemType": "attachment"}}
            for idx, key in enumerate(keys)
        }
        zot = _BatchCapableZotero(items_by_key=items_by_key)

        with patch.object(zsync.time, "sleep") as sleep_mock:
            ok, err = zsync.delete_attachment_keys(zot, keys, dry_run=False, items_by_key=items_by_key)

        self.assertEqual((ok, err), (60, 0))
        # Before (serial): 3 * 60 = 180 requests + 18s sleep. After: 2 POST /items batch requests + 0s sleep.
        self.assertEqual(len(zot.post_batches), 2)
        self.assertEqual([len(batch) for batch in zot.post_batches], [50, 10])
        self.assertEqual(zot.item_calls, [])
        self.assertEqual(zot.children_calls, [])
        self.assertEqual(zot.patch_calls, [])
        sleep_mock.assert_not_called()

        audit = self.audit_lines()
        self.assertEqual(len(audit), 60)
        self.assertEqual([line["item_key"] for line in audit], keys)
        self.assertTrue(all(line["action"] == "manual_duplicate_attachment" for line in audit))

    def test_delete_attachment_keys_fetches_missing_items_in_batch_and_trashes_cached_annotations_first(self):
        att1 = {"key": "ATT1", "version": 4, "data": {"key": "ATT1", "version": 4, "itemType": "attachment"}}
        ann1 = {
            "key": "ANN1",
            "version": 8,
            "data": {"key": "ANN1", "version": 8, "itemType": "annotation", "parentItem": "ATT1"},
        }
        zot = _BatchCapableZotero(items_by_key={"ATT1": att1, "ANN1": ann1})
        zot.last_modified_version = lambda: 10
        zot.collections = lambda **kwargs: []
        zot.everything = lambda results: results

        snapshot_path = os.path.join(self.work, "att_snapshot.json")
        cache = zsync.ZoteroLibraryCache(zot, path=snapshot_path)
        cache.refresh()

        with patch.object(zsync, "get_library_cache", return_value=cache), \
                patch.object(zsync.time, "sleep") as sleep_mock:
            ok, err = zsync.delete_attachment_keys(zot, ["ATT1"], dry_run=False)

        self.assertEqual((ok, err), (1, 0))
        sleep_mock.assert_not_called()
        self.assertEqual(zot.items_query_calls, ["ATT1"])
        self.assertEqual(zot.item_calls, [])
        # Two-phase trash: ANN1 first, ATT1 second.
        self.assertEqual([[p["key"] for p in batch] for batch in zot.post_batches], [["ANN1"], ["ATT1"]])
        (line,) = self.audit_lines()
        self.assertEqual(line["action"], "manual_duplicate_attachment")
        self.assertEqual(line["item_key"], "ATT1")
        self.assertEqual(line["children_trashed"], ["ANN1"])

    def test_build_duplicate_groups_preserves_raw_item_payload(self):
        att_a = {
            "key": "A1",
            "version": 1,
            "data": {"key": "A1", "filename": "Artigo.pdf", "dateAdded": "2024-01-01T00:00:00Z", "parentItem": "P1"},
        }
        att_b = {
            "key": "A2",
            "version": 2,
            "data": {"key": "A2", "filename": "Artigo.pdf", "dateAdded": "2025-01-01T00:00:00Z", "parentItem": "P2"},
        }
        groups = zsync.build_duplicate_groups([att_a, att_b])
        self.assertEqual(len(groups), 1)
        self.assertIs(groups[0]["keeper"]["item"], att_a)
        self.assertIs(groups[0]["to_delete"][0]["item"], att_b)


if __name__ == "__main__":
    unittest.main()
