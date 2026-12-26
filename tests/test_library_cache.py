"""Tests for US-013: incremental Zotero library snapshot."""
import copy
import json
import os
import shutil
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import zotero_sync_webdav as zsync


def make_item(
    key,
    *,
    item_type="book",
    title="",
    parent=None,
    date_added="2025-01-01T00:00:00Z",
    version=1,
    deleted=None,
    collections=None,
):
    data = {"key": key, "version": version, "itemType": item_type, "title": title, "dateAdded": date_added}
    if parent:
        data["parentItem"] = parent
    if deleted:
        data["deleted"] = 1
    if collections is not None:
        data["collections"] = list(collections)
    return {"key": key, "version": version, "data": data}


def make_collection(key, name="Colecao", *, parent=False, version=1, num_items=None):
    data = {"key": key, "version": version, "name": name, "parentCollection": parent}
    col = {"key": key, "version": version, "data": data}
    if num_items is not None:
        col["meta"] = {"numItems": num_items}
    return col


class FakeLibrary:
    """Server-side library with versions; records which requests the cache makes."""

    def __init__(self, items=(), collections=()):
        self.version = 10
        self.library_type = "users"
        self.library_id = "42"
        self.items_by_key = {}
        self.collections_by_key = {}
        self.trash_keys = set()
        self.deleted_keys = []
        self.deleted_collection_keys = []
        self.calls = []
        for item in items:
            self.items_by_key[item["key"]] = copy.deepcopy(item)
        for col in collections:
            self.collections_by_key[col["key"]] = copy.deepcopy(col)
        self.fail_incremental = False
        self.fail_incremental_collections = False

    # server-side mutations used by the tests
    def upsert(self, item, trashed=False):
        self.version += 1
        item = copy.deepcopy(item)
        item["version"] = item["data"]["version"] = self.version
        if trashed:
            item["data"]["deleted"] = 1
        self.items_by_key[item["key"]] = item

    def remove_permanently(self, key):
        self.version += 1
        self.items_by_key.pop(key, None)
        self.deleted_keys.append((self.version, key))

    def upsert_collection(self, collection):
        self.version += 1
        col = copy.deepcopy(collection)
        col["version"] = col["data"]["version"] = self.version
        self.collections_by_key[col["key"]] = col

    def remove_collection_permanently(self, key):
        self.version += 1
        self.collections_by_key.pop(key, None)
        self.deleted_collection_keys.append((self.version, key))

    # pyzotero surface
    def last_modified_version(self, **kwargs):
        self.calls.append("version")
        return self.version

    def items(self, since=None, includeTrashed=None, itemType=None, **kwargs):
        self.calls.append(("items", since, includeTrashed))
        if since is not None and self.fail_incremental:
            raise RuntimeError("boom")
        found = []
        for item in self.items_by_key.values():
            if item["data"]["itemType"] == "annotation":
                continue
            if since is not None and item["version"] <= since:
                continue
            if item["data"].get("deleted") and not includeTrashed:
                continue
            found.append(copy.deepcopy(item))
        return found

    def collections(self, since=None, **kwargs):
        self.calls.append(("collections", since))
        if since is not None and (self.fail_incremental or self.fail_incremental_collections):
            raise RuntimeError("collections boom")
        found = []
        for col in self.collections_by_key.values():
            if since is not None and col["version"] <= since:
                continue
            found.append(copy.deepcopy(col))
        return found

    def collection_items(self, key, limit=1, **kwargs):
        self.calls.append(("collection_items", key, limit))
        matches = [
            copy.deepcopy(item)
            for item in self.items_by_key.values()
            if not item["data"].get("deleted") and key in (item["data"].get("collections") or [])
        ]
        return matches[:limit] if limit else matches

    def delete_collection(self, payload):
        from types import SimpleNamespace
        key = payload.get("key")
        self.calls.append(("delete_collection", key, payload.get("version")))
        col = self.collections_by_key.get(key)
        if col is None:
            return SimpleNamespace(status_code=404)
        if payload.get("version") != col.get("version"):
            return SimpleNamespace(status_code=412)
        self.remove_collection_permanently(key)
        return SimpleNamespace(status_code=204)

    def everything(self, results):
        return results

    def deleted(self, since=None, **kwargs):
        self.calls.append(("deleted", since))
        return {
            "items": [key for version, key in self.deleted_keys if version > since],
            "collections": [key for version, key in self.deleted_collection_keys if version > since],
        }


class LibraryCacheTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.path = os.path.join(self.dir, "snapshot.json")

    def cache(self, library, **kwargs):
        return zsync.ZoteroLibraryCache(library, path=self.path, **kwargs)

    def item_fetches(self, library):
        return [call for call in library.calls if isinstance(call, tuple) and call[0] == "items"]

    def collection_fetches(self, library):
        return [call for call in library.calls if isinstance(call, tuple) and call[0] == "collections"]


class RefreshTests(LibraryCacheTestCase):
    def test_first_refresh_is_full_and_a_repeat_without_changes_fetches_no_items(self):
        library = FakeLibrary([make_item("A", title="x" * 25)])
        cache = self.cache(library)

        self.assertEqual(cache.refresh(), "full")
        library.calls.clear()
        self.assertEqual(cache.refresh(), "unchanged")

        self.assertEqual(self.item_fetches(library), [])
        self.assertEqual(library.calls, ["version"])

    def test_incremental_applies_edits_trash_and_permanent_deletes(self):
        library = FakeLibrary([
            make_item("EDIT", title="old title " * 3),
            make_item("TRASH", title="to trash " * 4),
            make_item("GONE", title="to delete " * 4),
        ])
        cache = self.cache(library)
        cache.refresh()

        library.upsert(make_item("EDIT", title="new title " * 3))
        library.upsert(make_item("TRASH", title="to trash " * 4), trashed=True)
        library.upsert(make_item("ADDED", title="added later " * 3))
        library.remove_permanently("GONE")

        self.assertEqual(cache.refresh(), "incremental")
        self.assertEqual(set(cache.items), {"EDIT", "ADDED"})
        self.assertTrue(cache.items["EDIT"]["data"]["title"].startswith("new title"))

    def test_item_restored_from_trash_returns_to_the_snapshot(self):
        library = FakeLibrary([make_item("A", title="restore me " * 3)])
        cache = self.cache(library)
        cache.refresh()
        library.upsert(make_item("A", title="restore me " * 3), trashed=True)
        cache.refresh()
        self.assertNotIn("A", cache.items)

        library.upsert(make_item("A", title="restore me " * 3))
        cache.refresh()

        self.assertIn("A", cache.items)

    def test_plain_since_would_miss_trashed_items_so_the_request_asks_for_them(self):
        library = FakeLibrary([make_item("A", title="t" * 25)])
        cache = self.cache(library)
        cache.refresh()
        library.calls.clear()
        library.upsert(make_item("A", title="t" * 25), trashed=True)

        cache.refresh()

        self.assertEqual(self.item_fetches(library), [("items", 10, 1)])

    def test_failed_incremental_falls_back_to_a_full_reload_that_is_still_correct(self):
        library = FakeLibrary([make_item("A", title="a" * 25)])
        cache = self.cache(library)
        cache.refresh()
        library.upsert(make_item("B", title="b" * 25))
        library.fail_incremental = True

        self.assertEqual(cache.refresh(), "full")
        self.assertEqual(set(cache.items), {"A", "B"})

    def test_library_version_going_backwards_forces_a_full_reload(self):
        library = FakeLibrary([make_item("A", title="a" * 25)])
        cache = self.cache(library)
        cache.refresh()
        library.version = 3
        self.assertEqual(cache.refresh(), "full")


class PersistenceTests(LibraryCacheTestCase):
    def test_a_new_instance_resumes_incrementally_from_the_stored_version(self):
        library = FakeLibrary([make_item("A", title="a" * 25)])
        self.cache(library).refresh()
        library.upsert(make_item("B", title="b" * 25))
        library.calls.clear()

        second = self.cache(library)

        self.assertEqual(second.refresh(), "incremental")
        self.assertEqual(self.item_fetches(library), [("items", 10, 1)])
        self.assertEqual(set(second.items), {"A", "B"})

    def test_corrupt_snapshot_is_ignored_and_rebuilt(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("{ not json")
        library = FakeLibrary([make_item("A", title="a" * 25)])

        cache = self.cache(library)

        self.assertEqual(cache.refresh(), "full")
        self.assertEqual(set(cache.items), {"A"})
        with open(self.path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["version"], library.version)

    def test_snapshot_from_another_library_or_schema_is_not_trusted(self):
        library = FakeLibrary([make_item("A", title="a" * 25)])
        self.cache(library).refresh()
        with open(self.path, encoding="utf-8") as handle:
            payload = json.load(handle)
        payload["library"] = "users/999"
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)

        self.assertEqual(self.cache(library).refresh(), "full")

    def test_weekly_full_refresh_bounds_drift(self):
        library = FakeLibrary([make_item("A", title="a" * 25)])
        start = datetime(2026, 10, 1, tzinfo=UTC)
        self.cache(library, full_refresh_days=7, now=lambda: start).refresh()
        library.upsert(make_item("B", title="b" * 25))

        soon = self.cache(library, full_refresh_days=7, now=lambda: start + timedelta(days=3))
        self.assertEqual(soon.refresh(), "incremental")

        due = self.cache(library, full_refresh_days=7, now=lambda: start + timedelta(days=8))
        self.assertEqual(due.refresh(), "full")


class DerivedListsTests(LibraryCacheTestCase):
    def build(self):
        library = FakeLibrary([
            make_item("OLD", title="older article title " * 2, date_added="2024-01-01T00:00:00Z"),
            make_item("NEW", title="newer article title " * 2, date_added="2026-01-01T00:00:00Z"),
            make_item("ATT_OLD", item_type="attachment", title="a.pdf", parent="OLD", date_added="2024-01-02T00:00:00Z"),
            make_item("ATT_NEW", item_type="attachment", title="b.pdf", parent="NEW", date_added="2026-01-02T00:00:00Z"),
            make_item("NOTE", item_type="note", title="", parent="NEW"),
            make_item("UNTITLED", title=""),
            make_item("ANNOT", item_type="annotation", parent="ATT_NEW"),
        ])
        cache = self.cache(library)
        cache.refresh()
        return cache

    def test_bibliographic_items_are_top_level_titled_non_attachments_newest_first(self):
        keys = [item["key"] for item in self.build().bibliographic_items()]
        self.assertEqual(keys, ["NEW", "OLD"])

    def test_bibliographic_items_by_keys_filters_types_untitled_missing_and_isolates_copies(self):
        cache = self.build()
        cache.items["TOP_NOTE"] = make_item("TOP_NOTE", item_type="note", title="standalone note")
        cache.items["TOP_ANNOT"] = make_item("TOP_ANNOT", item_type="annotation", title="standalone annotation")
        cache.items["CHILD_BIB"] = make_item("CHILD_BIB", item_type="journalArticle", title="child article", parent="NEW")

        # Default include_untitled=False skips UNTITLED and non-bibliographic / missing / empty keys
        titled_only = cache.bibliographic_items_by_keys(
            ["OLD", "UNTITLED", "ATT_NEW", "NOTE", "TOP_NOTE", "TOP_ANNOT", "CHILD_BIB", "MISSING", "", None]
        )
        self.assertEqual(set(titled_only), {"OLD"})

        # include_untitled=True includes UNTITLED while still excluding attachments, notes, annotations, and children
        with_untitled = cache.bibliographic_items_by_keys(
            ["OLD", "UNTITLED", "UNTITLED", "ATT_NEW", "NOTE", "TOP_NOTE", "TOP_ANNOT", "CHILD_BIB", "MISSING", "", None],
            read_only=False,
            include_untitled=True,
        )
        self.assertEqual(set(with_untitled), {"OLD", "UNTITLED"})

        # Copy isolation when read_only=False
        with_untitled["UNTITLED"]["data"]["title"] = "repaired title"
        with_untitled["UNTITLED"]["version"] = 999
        self.assertEqual(cache.items["UNTITLED"]["data"]["title"], "")
        self.assertEqual(cache.items["UNTITLED"]["version"], 1)

        # Direct reference when read_only=True
        ro = cache.bibliographic_items_by_keys(["UNTITLED"], read_only=True, include_untitled=True)
        self.assertIs(ro["UNTITLED"], cache.items["UNTITLED"])

    def test_bibliographic_items_by_keys_skips_sorting_and_deepcopies_only_matched_unique_keys(self):
        items = [
            make_item(f"BIB{i:04d}", title=f"article {i}", date_added="2025-01-01T00:00:00Z")
            for i in range(50)
        ]
        items.append(make_item("UNTITLED_1", title="", date_added="2025-01-02T00:00:00Z"))
        items.append(make_item("UNTITLED_2", title="", date_added="2025-01-03T00:00:00Z"))
        items.append(make_item("ATT_1", item_type="attachment", title="doc.pdf", parent="UNTITLED_1"))
        cache = self.cache(FakeLibrary(items))
        cache.refresh()

        with patch.object(zsync.ZoteroLibraryCache, "_sort_items", wraps=zsync.ZoteroLibraryCache._sort_items) as sort_spy, \
                patch.object(zsync.copy, "deepcopy", wraps=zsync.copy.deepcopy) as deepcopy_spy:
            found = cache.bibliographic_items_by_keys(
                ["UNTITLED_1", "UNTITLED_1", "UNTITLED_2", "ATT_1", "MISSING", ""],
                read_only=False,
                include_untitled=True,
            )

        self.assertEqual(set(found), {"UNTITLED_1", "UNTITLED_2"})
        sort_spy.assert_not_called()
        self.assertEqual(deepcopy_spy.call_count, 2)

        with patch.object(zsync.ZoteroLibraryCache, "_sort_items", wraps=zsync.ZoteroLibraryCache._sort_items) as sort_spy, \
                patch.object(zsync.copy, "deepcopy", wraps=zsync.copy.deepcopy) as deepcopy_spy:
            found_ro = cache.bibliographic_items_by_keys(
                ["UNTITLED_1", "UNTITLED_2"],
                read_only=True,
                include_untitled=True,
            )

        self.assertEqual(set(found_ro), {"UNTITLED_1", "UNTITLED_2"})
        sort_spy.assert_not_called()
        deepcopy_spy.assert_not_called()

    def test_attachments_are_newest_first_and_annotations_are_never_stored(self):
        cache = self.build()
        self.assertEqual([item["key"] for item in cache.attachments()], ["ATT_NEW", "ATT_OLD"])
        self.assertNotIn("ANNOT", cache.items)

    def test_callers_mutating_returned_items_do_not_change_the_snapshot(self):
        cache = self.build()
        returned = cache.attachments()
        returned[0]["data"]["title"] = "mutated by caller"
        returned[0]["_timestamp"] = 1.0

        again = cache.attachments()
        self.assertEqual(again[0]["data"]["title"], "b.pdf")
        self.assertNotIn("_timestamp", again[0])

    def test_children_for_parents_groups_non_deleted_children_and_returns_isolated_copies(self):
        cache = self.build()
        cache.items["DEL_CHILD"] = make_item(
            "DEL_CHILD", item_type="attachment", title="deleted.pdf", parent="NEW", deleted=True
        )

        grouped = cache.children_for_parents(["NEW", "OLD", "NO_CHILDREN"])

        self.assertEqual(set(grouped), {"NEW", "OLD", "NO_CHILDREN"})
        self.assertEqual({item["key"] for item in grouped["NEW"]}, {"ATT_NEW", "NOTE"})
        self.assertEqual([item["key"] for item in grouped["OLD"]], ["ATT_OLD"])
        self.assertEqual(grouped["NO_CHILDREN"], [])
        self.assertEqual(cache.children_for_parents([]), {})

        grouped["OLD"][0]["data"]["title"] = "mutated child"
        grouped["OLD"][0]["extra"] = True
        fresh = cache.children_for_parents(["OLD"])
        self.assertEqual(fresh["OLD"][0]["data"]["title"], "a.pdf")
        self.assertNotIn("extra", fresh["OLD"][0])


class CollectorFallbackTests(unittest.TestCase):
    def test_attachment_collector_uses_the_legacy_listing_when_the_snapshot_fails(self):
        legacy = ([make_item("L", item_type="attachment", title="x.pdf")], {"x": 1}, {"x": 1})
        with patch.object(zsync, "get_library_cache", side_effect=RuntimeError("no snapshot")), \
                patch.object(zsync, "collect_all_attachments_full", return_value=legacy) as full:
            result = zsync.collect_all_attachments(object(), {})
        full.assert_called_once()
        self.assertIs(result, legacy)

    def test_bibliographic_collector_uses_the_legacy_listing_when_the_snapshot_fails(self):
        stats = {}
        with patch.object(zsync, "get_library_cache", side_effect=RuntimeError("no snapshot")), \
                patch.object(zsync, "collect_all_bibliographic_items_full", return_value=[make_item("B", title="t" * 25)]):
            items = zsync.collect_all_bibliographic_items(object(), stats)
        self.assertEqual([item["key"] for item in items], ["B"])
        self.assertEqual(stats["zotero_bibliographic_scanned"], 1)


class ViewMemoizationAndFlagsTests(LibraryCacheTestCase):
    def build_with_library(self):
        library = FakeLibrary([
            make_item("OLD", title="older article title " * 2, date_added="2024-01-01T00:00:00Z"),
            make_item("NEW", title="newer article title " * 2, date_added="2026-01-01T00:00:00Z"),
            make_item("ATT_OLD", item_type="attachment", title="a.pdf", parent="OLD", date_added="2024-01-02T00:00:00Z"),
            make_item("ATT_NEW", item_type="attachment", title="b.pdf", parent="NEW", date_added="2026-01-02T00:00:00Z"),
        ])
        cache = self.cache(library)
        cache.refresh()
        return library, cache

    def test_sorted_views_are_memoized_per_revision_and_not_resorted_on_repeat_calls(self):
        _, cache = self.build_with_library()
        with patch.object(zsync.ZoteroLibraryCache, "_sort_items", wraps=zsync.ZoteroLibraryCache._sort_items) as sort_spy:
            att1 = cache.attachments()
            att2 = cache.attachments(read_only=True)
            bib1 = cache.bibliographic_items()
            bib2 = cache.bibliographic_items(read_only=True)
            all1 = cache.all_items()
            all2 = cache.all_items(read_only=True)

        self.assertEqual(sort_spy.call_count, 3)
        self.assertEqual([i["key"] for i in att1], [i["key"] for i in att2])
        self.assertEqual([i["key"] for i in bib1], [i["key"] for i in bib2])
        self.assertEqual([i["key"] for i in all1], [i["key"] for i in all2])

    def test_revision_invalidates_views_on_load_full_and_incremental_but_not_unchanged(self):
        library, cache = self.build_with_library()
        rev_after_full = cache._revision
        self.assertGreater(rev_after_full, 0)

        view_before = cache.attachments(read_only=True)
        self.assertEqual(cache.refresh(), "unchanged")
        self.assertEqual(cache._revision, rev_after_full)
        self.assertIs(cache.attachments(read_only=True), view_before)

        # Incremental update bumps revision and rebuilds view
        library.upsert(make_item("ATT_NEWER", item_type="attachment", title="c.pdf", parent="NEW", date_added="2026-06-01T00:00:00Z"))
        self.assertEqual(cache.refresh(), "incremental")
        self.assertEqual(cache._revision, rev_after_full + 1)
        view_after_inc = cache.attachments(read_only=True)
        self.assertIsNot(view_after_inc, view_before)
        self.assertEqual([i["key"] for i in view_after_inc], ["ATT_NEWER", "ATT_NEW", "ATT_OLD"])

        # Forced full refresh bumps revision again
        library.version = 1
        self.assertEqual(cache.refresh(), "full")
        self.assertEqual(cache._revision, rev_after_full + 2)
        self.assertIsNot(cache.attachments(read_only=True), view_after_inc)

        # _load() on a fresh instance bumps revision from 0 to 1
        fresh = self.cache(library)
        self.assertEqual(fresh._revision, 0)
        fresh._load()
        self.assertEqual(fresh._revision, 1)
        self.assertEqual([i["key"] for i in fresh.attachments(read_only=True)], ["ATT_NEWER", "ATT_NEW", "ATT_OLD"])

    def test_read_only_views_skip_deepcopy_while_default_still_copies(self):
        _, cache = self.build_with_library()
        expected_att = cache.attachments()
        expected_bib = cache.bibliographic_items()
        expected_all = cache.all_items()

        with patch.object(zsync.copy, "deepcopy", side_effect=AssertionError("deepcopy must not be called for read_only=True")):
            ro_att = cache.attachments(read_only=True)
            ro_bib = cache.bibliographic_items(read_only=True)
            ro_all = cache.all_items(read_only=True)

        self.assertEqual([i["key"] for i in ro_att], [i["key"] for i in expected_att])
        self.assertEqual([i["key"] for i in ro_bib], [i["key"] for i in expected_bib])
        self.assertEqual([i["key"] for i in ro_all], [i["key"] for i in expected_all])
        self.assertIs(cache.attachments(read_only=True), ro_att)
        self.assertIs(cache.bibliographic_items(read_only=True), ro_bib)
        self.assertIs(cache.all_items(read_only=True), ro_all)

    def test_collectors_coalesce_refresh_when_false_and_still_load_cold_cache(self):
        library = FakeLibrary([
            make_item("P1", title="article title " * 3, date_added="2026-01-01T00:00:00Z"),
            make_item("A1", item_type="attachment", title="doc.pdf", parent="P1", date_added="2026-01-02T00:00:00Z"),
        ])
        cold_cache = self.cache(library)
        stats = {}
        with patch.object(zsync, "get_library_cache", return_value=cold_cache):
            # Cold cache still refreshes even when refresh=False
            items, _, _ = zsync.collect_all_attachments(
                library, stats, refresh=False, read_only=True, include_indexes=False,
            )
            self.assertEqual([i["key"] for i in items], ["A1"])
            self.assertEqual(library.calls.count("version"), 1)

            # Subsequent refresh=False reads skip cache.refresh() completely
            bib = zsync.collect_all_bibliographic_items(library, stats, refresh=False, read_only=True)
            att2, _, _ = zsync.collect_all_attachments(
                library, stats, refresh=False, read_only=True, include_indexes=False,
            )
            self.assertEqual([i["key"] for i in bib], ["P1"])
            self.assertEqual([i["key"] for i in att2], ["A1"])
            self.assertEqual(library.calls.count("version"), 1)

            # Explicit refresh=True triggers version check again
            zsync.collect_all_bibliographic_items(library, stats, refresh=True, read_only=True)
            self.assertEqual(library.calls.count("version"), 2)

    def test_include_indexes_false_skips_indexing_and_updates_stats(self):
        library, cache = self.build_with_library()
        library.calls.clear()
        stats = {}
        with patch.object(zsync, "get_library_cache", return_value=cache), \
                patch.object(zsync, "index_attachment_items", side_effect=AssertionError("index_attachment_items should be skipped")):
            items, basic, agg = zsync.collect_all_attachments(
                library, stats, refresh=False, read_only=True, include_indexes=False,
            )

        self.assertEqual([i["key"] for i in items], ["ATT_NEW", "ATT_OLD"])
        self.assertEqual(basic, {})
        self.assertEqual(agg, {})
        self.assertEqual(stats["zotero_attachments_scanned"], 2)
        self.assertEqual(stats["library_fetch_mode"], "full")
        self.assertNotIn("_timestamp", items[0])
        self.assertNotIn("_parsed_date_added", items[0])

    def test_read_only_with_include_indexes_true_succeeds_without_deepcopy_or_mutation(self):
        library, cache = self.build_with_library()
        before_items = copy.deepcopy(cache.items)
        stats_rw = {}
        stats_ro = {}

        with patch.object(zsync, "get_library_cache", return_value=cache):
            rw_items, rw_basic, rw_agg = zsync.collect_all_attachments(
                library, stats_rw, refresh=False, read_only=False, include_indexes=True,
            )
            with patch.object(
                zsync.copy,
                "deepcopy",
                side_effect=AssertionError("deepcopy must not be called for read_only=True"),
            ), patch.object(
                zsync,
                "parse_zotero_date",
                side_effect=AssertionError("parse_zotero_date must not be called by index_attachment_items"),
            ):
                ro_items, ro_basic, ro_agg = zsync.collect_all_attachments(
                    library, stats_ro, refresh=False, read_only=True, include_indexes=True,
                )

        self.assertEqual([i["key"] for i in ro_items], [i["key"] for i in rw_items])
        self.assertEqual(ro_basic, rw_basic)
        self.assertEqual(ro_agg, rw_agg)
        self.assertIsNot(ro_basic, rw_basic)
        self.assertIsNot(ro_agg, rw_agg)
        self.assertEqual(stats_ro["zotero_attachments_scanned"], 2)
        self.assertEqual(cache.items, before_items)
        for item in ro_items:
            self.assertNotIn("_timestamp", item)
            self.assertNotIn("_parsed_date_added", item)

    def test_rename_helpers_do_not_mutate_cached_items_in_library_cache(self):
        import hashlib

        class UpdatingFakeLibrary(FakeLibrary):
            def __init__(self, items=()):
                super().__init__(items)
                self.updated = []

            def update_item(self, payload):
                self.updated.append(copy.deepcopy(payload))
                return True

        local_dir = os.path.join(self.dir, "storage")
        drive_dir = os.path.join(self.dir, "drive")
        os.makedirs(local_dir, exist_ok=True)
        os.makedirs(drive_dir, exist_ok=True)

        par1 = {
            "key": "PAR1",
            "version": 10,
            "data": {
                "key": "PAR1",
                "version": 10,
                "itemType": "journalArticle",
                "title": "Study One",
                "creators": [{"creatorType": "author", "lastName": "Silva"}],
                "date": "2024",
                "dateAdded": "2024-01-01T00:00:00Z",
            },
        }
        par2 = {
            "key": "PAR2",
            "version": 10,
            "data": {
                "key": "PAR2",
                "version": 10,
                "itemType": "journalArticle",
                "title": "Materialized Two",
                "creators": [{"creatorType": "author", "lastName": "Souza"}],
                "date": "2025",
                "dateAdded": "2025-01-01T00:00:00Z",
            },
        }
        att_st = {
            "key": "ST1",
            "version": 10,
            "data": {
                "key": "ST1",
                "version": 10,
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
                "title": "Cópia de Standalone.pdf",
                "filename": "Cópia de Standalone.pdf",
                "path": "storage:Cópia de Standalone.pdf",
                "dateAdded": "2025-01-02T00:00:00Z",
            },
        }
        att_mt = {
            "key": "MT1",
            "version": 10,
            "data": {
                "key": "MT1",
                "version": 10,
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
                "parentItem": "PAR1",
                "title": "raw.pdf",
                "filename": "raw.pdf",
                "path": "storage:raw.pdf",
                "dateAdded": "2025-01-03T00:00:00Z",
            },
        }
        att_mz = {
            "key": "MZ1",
            "version": 10,
            "data": {
                "key": "MZ1",
                "version": 10,
                "itemType": "attachment",
                "contentType": "application/pdf",
                "linkMode": "imported_file",
                "parentItem": "PAR2",
                "title": "raw_mat.pdf",
                "filename": "raw_mat.pdf",
                "path": "storage:raw_mat.pdf",
                "dateAdded": "2025-01-04T00:00:00Z",
            },
        }

        library = UpdatingFakeLibrary([par1, par2, att_st, att_mt, att_mz])
        cache = self.cache(library)
        cache.refresh()
        before_snapshot = copy.deepcopy(cache.items)

        os.makedirs(os.path.join(local_dir, "MZ1"), exist_ok=True)
        mz_content = b"%PDF-1.4 materialized-content"
        mz_local_path = os.path.join(local_dir, "MZ1", "raw_mat.pdf")
        mz_drive_path = os.path.join(drive_dir, "raw_mat.pdf")
        for path in (mz_local_path, mz_drive_path):
            with open(path, "wb") as handle:
                handle.write(mz_content)
        mz_hash = hashlib.sha256(mz_content).hexdigest()

        ro_by_key = {item["key"]: item for item in cache.attachments(read_only=True)}
        parent_items_by_key = zsync.build_item_by_key(cache.bibliographic_items(read_only=True))
        stats = {
            "renamed_local": 0,
            "renamed_webdav": 0,
            "canonical_attachment_names": 0,
            "errors": 0,
            "mtime_ties": 0,
            "materialized_from_zotero": 0,
            "downloaded_from_zotero": 0,
        }

        with patch.object(zsync, "LOCAL_COPY_DIR", local_dir), \
                patch.object(zsync, "TARGET_FOLDER", drive_dir), \
                patch.object(zsync, "_LIBRARY_CACHE", cache):
            self.assertTrue(zsync.normalize_standalone_attachment_names(library, [ro_by_key["ST1"]], stats))
            self.assertTrue(
                zsync.enforce_attachment_metadata_filenames(library, [ro_by_key["MT1"]], parent_items_by_key, stats)
            )
            before_materialize_canonical = stats["canonical_attachment_names"]
            zsync.materialize_zotero_attachments_to_drive(
                zot=library,
                attachments=[ro_by_key["MZ1"]],
                parent_items_by_key=parent_items_by_key,
                collection_by_key={},
                drive_name_index={zsync.normalize_filename("raw_mat.pdf"): mz_drive_path},
                drive_aggressive_index={zsync.normalize_aggressive("raw_mat.pdf"): mz_drive_path},
                drive_path_index={},
                drive_path_aggressive_index={},
                drive_hash_index={
                    mz_hash: [{
                        "path": mz_drive_path,
                        "filename": "raw_mat.pdf",
                        "mtime": os.path.getmtime(mz_drive_path),
                    }],
                },
                key_to_path={"MZ1": mz_local_path},
                stats=stats,
                tie_conflicts=[],
            )
            self.assertEqual(stats["canonical_attachment_names"], before_materialize_canonical + 1)
            # Even a direct call passing a live cache dict must not mutate ZoteroLibraryCache.items
            self.assertTrue(
                zsync.update_zotero_attachment_filename(library, "ST1", "DirectRename.pdf", ro_by_key["ST1"])
            )

        self.assertEqual(cache.items, before_snapshot)

    def test_run_repair_titles_mode_uses_read_only_without_indexes_or_deepcopy(self):
        import io
        from contextlib import redirect_stdout

        library, cache = self.build_with_library()
        recorded_kwargs = []
        original_collect = zsync.collect_all_attachments

        def spy_collect(*args, **kwargs):
            recorded_kwargs.append(dict(kwargs))
            return original_collect(*args, **kwargs)

        with patch.object(zsync, "load_config"), \
                patch.object(zsync, "check_environment_requirements", return_value=None), \
                patch.object(zsync, "connect_zotero_client", return_value=library), \
                patch.object(zsync, "get_library_cache", return_value=cache), \
                patch.object(zsync, "collect_all_attachments", side_effect=spy_collect), \
                patch.object(
                    zsync.copy,
                    "deepcopy",
                    side_effect=AssertionError("deepcopy must not be called in run_repair_titles_mode"),
                ), \
                patch.object(
                    zsync,
                    "index_attachment_items",
                    side_effect=AssertionError("index_attachment_items must not be called in run_repair_titles_mode"),
                ), \
                patch.object(zsync, "repair_institutional_parent_titles", return_value=[]), \
                redirect_stdout(io.StringIO()):
            rc = zsync.run_repair_titles_mode(dry_run=True)

        self.assertEqual(rc, 0)
        self.assertEqual(recorded_kwargs, [{"read_only": True, "include_indexes": False}])

    def test_library_health_mode_requests_read_only_view_when_supported(self):
        _, cache = self.build_with_library()
        called_with = []
        original_all_items = cache.all_items

        def spy_all_items(read_only=False):
            called_with.append(read_only)
            return original_all_items(read_only=read_only)

        cache.all_items = spy_all_items
        with patch.object(zsync, "connect_zotero_client", return_value=object()), \
                patch.object(zsync, "get_library_cache", return_value=cache), \
                patch.object(zsync, "fetch_zotero_collections", return_value=[]), \
                patch("builtins.print"):
            zsync.run_library_health_mode()
        self.assertEqual(called_with, [True])

    def test_quota_audit_and_duplicates_report_make_single_version_check_and_skip_indexing(self):
        import importlib
        import io
        from contextlib import redirect_stdout
        audit = importlib.import_module("zotero_storage_quota_audit")

        library, cache = self.build_with_library()
        library.calls.clear()
        with patch.object(audit.zsync, "connect_zotero_client", return_value=library), \
                patch.object(audit.zsync, "get_library_cache", return_value=cache), \
                patch.object(audit, "get_desktop_storage_settings", return_value={"protocol": "webdav", "url": ""}), \
                patch.object(audit.zsync, "index_attachment_items", side_effect=AssertionError("must skip indexing")), \
                patch("sys.argv", ["zotero_storage_quota_audit.py", "--json"]), \
                redirect_stdout(io.StringIO()):
            audit.main()
        self.assertEqual(library.calls.count("version"), 1)

        library.calls.clear()
        with patch.object(zsync, "connect_zotero_client", return_value=library), \
                patch.object(zsync, "get_library_cache", return_value=cache), \
                patch.object(zsync, "TARGET_FOLDER", self.dir), \
                patch.object(zsync, "fetch_zotero_collections", return_value=[]), \
                patch.object(zsync, "collect_all_pdfs", return_value=[]), \
                patch.object(zsync, "index_attachment_items", side_effect=AssertionError("must skip indexing")), \
                redirect_stdout(io.StringIO()):
            zsync.run_duplicates_report_mode()
        self.assertEqual(library.calls.count("version"), 1)

    def test_run_sync_mode_steady_state_makes_one_version_check_and_refreshes_after_write(self):
        import io
        from contextlib import ExitStack, redirect_stdout

        pdf_dir = os.path.join(self.dir, "drive")
        local_dir = os.path.join(self.dir, "storage")
        os.makedirs(pdf_dir, exist_ok=True)
        os.makedirs(os.path.join(local_dir, "ATT_NEW"), exist_ok=True)
        pdf_path = os.path.join(pdf_dir, "b.pdf")
        local_pdf = os.path.join(local_dir, "ATT_NEW", "b.pdf")
        for path in (pdf_path, local_pdf):
            with open(path, "wb") as handle:
                handle.write(b"%PDF-1.4 steady-state test content")

        library, cache = self.build_with_library()

        def run_once(write_on_rename: bool) -> int:
            library.calls.clear()
            with ExitStack() as stack:
                for ctx in (
                    patch.object(zsync, "TARGET_FOLDER", pdf_dir),
                    patch.object(zsync, "LOCAL_COPY_DIR", local_dir),
                    patch.object(zsync, "ensure_single_instance"),
                    patch.object(zsync, "check_environment_requirements"),
                    patch.object(zsync, "connect_zotero_client", return_value=library),
                    patch.object(zsync, "get_library_cache", return_value=cache),
                    patch.object(zsync, "publish_sync_status"),
                    patch.object(zsync, "finalize_execution"),
                    patch.object(zsync, "preprocess_drive_duplicate_folders"),
                    patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                    patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                    patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                    patch.object(zsync, "fetch_zotero_collections", return_value=[]),
                    patch.object(zsync, "reconcile_collection_folder_renames", return_value=write_on_rename),
                    patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                    patch.object(zsync, "ensure_unified_vault_collection_directories"),
                    patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                    patch.object(zsync, "probe_pdf_content_read", return_value=True),
                    patch.object(zsync, "materialize_zotero_attachments_to_drive"),
                    patch.object(zsync, "reconcile_drive_collection_paths"),
                    patch.object(zsync, "prune_superseded_collections", return_value=False),
                    patch.object(zsync, "web_cache_enabled", return_value=True),
                    patch.object(zsync, "reconcile_zotero_web_cache"),
                    patch.object(zsync, "write_folder_ledger_if_clean"),
                    redirect_stdout(io.StringIO()),
                ):
                    stack.enter_context(ctx)
                zsync.run_sync_mode()
            return library.calls.count("version")

        # Steady-state: 6 snapshot reads across sync + web cache -> 1 last_modified_version() call
        self.assertEqual(run_once(write_on_rename=False), 1)
        # Write during sync marks snapshot dirty -> next read refreshes -> 2 calls
        self.assertEqual(run_once(write_on_rename=True), 2)


class CollectionCacheTests(LibraryCacheTestCase):
    def test_full_reload_persists_schema_2_and_unchanged_makes_zero_collection_fetches(self):
        library = FakeLibrary(
            [make_item("A", title="article title " * 2, collections=["C1"])],
            [make_collection("C1", "Pesquisa", version=10, num_items=1)],
        )
        cache = self.cache(library)

        self.assertEqual(cache.refresh(), "full")
        self.assertEqual(self.collection_fetches(library), [("collections", None)])
        self.assertEqual([c["key"] for c in cache.collections()], ["C1"])

        with open(self.path, encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(payload["schema"], 2)
        self.assertEqual(set(payload["collections"]), {"C1"})

        library.calls.clear()
        reloaded = self.cache(library)
        self.assertEqual(reloaded.refresh(), "unchanged")
        self.assertEqual(library.calls, ["version"])
        self.assertEqual(self.collection_fetches(library), [])
        self.assertEqual([c["key"] for c in reloaded.collections(read_only=True)], ["C1"])

    def test_schema_1_snapshot_triggers_one_full_reload_and_writes_schema_2(self):
        schema_1_payload = {
            "schema": 1,
            "library": "users/42",
            "version": 10,
            "full_at": datetime(2026, 10, 1, tzinfo=UTC).isoformat(),
            "items": {"A": make_item("A", title="legacy item " * 2, version=10)},
        }
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(schema_1_payload, handle)

        library = FakeLibrary(
            [make_item("A", title="legacy item " * 2, version=10)],
            [make_collection("C1", "Historia", version=10, num_items=0)],
        )
        cache = self.cache(library)

        self.assertEqual(cache.refresh(), "full")
        self.assertEqual(self.collection_fetches(library), [("collections", None)])
        self.assertEqual([c["key"] for c in cache.collections()], ["C1"])
        with open(self.path, encoding="utf-8") as handle:
            migrated = json.load(handle)
        self.assertEqual(migrated["schema"], 2)
        self.assertIn("C1", migrated["collections"])

    def test_incremental_upserts_and_deletes_collections_without_full_pagination(self):
        library = FakeLibrary(
            [make_item("A", title="item a " * 3, version=10)],
            [
                make_collection("C_KEEP", "Manter", version=10, num_items=1),
                make_collection("C_EDIT", "Antigo", version=10, num_items=2),
                make_collection("C_GONE", "Apagar", version=10, num_items=0),
            ],
        )
        cache = self.cache(library)
        cache.refresh()
        library.calls.clear()

        library.upsert_collection(make_collection("C_EDIT", "Renomeado", num_items=2))
        library.upsert_collection(make_collection("C_NEW", "Nova", num_items=0))
        library.remove_collection_permanently("C_GONE")

        self.assertEqual(cache.refresh(), "incremental")
        self.assertEqual(self.collection_fetches(library), [("collections", 10)])
        by_key = {col["key"]: col for col in cache.collections()}
        self.assertEqual(set(by_key), {"C_KEEP", "C_EDIT", "C_NEW"})
        self.assertEqual(by_key["C_EDIT"]["data"]["name"], "Renomeado")
        self.assertEqual(by_key["C_EDIT"]["version"], 11)
        self.assertEqual(by_key["C_NEW"]["data"]["name"], "Nova")

    def test_failed_incremental_collections_falls_back_to_full_reload(self):
        library = FakeLibrary(
            [make_item("A", title="item a " * 3, version=10)],
            [make_collection("C1", "Original", version=10)],
        )
        cache = self.cache(library)
        cache.refresh()
        library.upsert_collection(make_collection("C2", "Nova"))
        library.fail_incremental_collections = True

        self.assertEqual(cache.refresh(), "full")
        self.assertEqual({col["key"] for col in cache.collections()}, {"C1", "C2"})

    def test_collections_view_copies_by_default_and_memoizes_read_only_views(self):
        library = FakeLibrary(
            [],
            [
                make_collection("C2", "Beta", version=10),
                make_collection("C1", "Alpha", version=10),
            ],
        )
        cache = self.cache(library)
        cache.refresh()

        copied = cache.collections()
        self.assertEqual([c["key"] for c in copied], ["C1", "C2"])
        copied[0]["data"]["name"] = "mutated by caller"
        self.assertEqual(cache.collections()[0]["data"]["name"], "Alpha")

        with patch.object(zsync.copy, "deepcopy", side_effect=AssertionError("deepcopy must not run for read_only=True")):
            ro1 = cache.collections(read_only=True)
            ro2 = cache.collections(read_only=True)
        self.assertIs(ro1, ro2)
        self.assertEqual([c["key"] for c in ro1], ["C1", "C2"])

        library.upsert_collection(make_collection("C3", "Gamma"))
        self.assertEqual(cache.refresh(), "incremental")
        ro3 = cache.collections(read_only=True)
        self.assertIsNot(ro3, ro1)
        self.assertEqual([c["key"] for c in ro3], ["C1", "C2", "C3"])

    def test_moving_item_out_invalidates_meta_num_items_for_merge_and_duplicate_cleanup(self):
        library = FakeLibrary(
            [
                make_item("P1", title="article one " * 3, version=10, collections=["COLD0001"]),
                make_item("P2", title="article two " * 3, version=10, collections=["CDUPEMPT"]),
                make_item("P3", title="article three " * 3, version=10, collections=["CDUPKEEP"]),
            ],
            [
                make_collection("COLD0001", "Pasta Antiga", version=10, num_items=1),
                make_collection("CNEW0001", "Pasta Nova", version=10, num_items=0),
                make_collection("CDUPKEEP", "Tema", version=10, num_items=1),
                make_collection("CDUPEMPT", "Tema [Autor]", version=10, num_items=1),
            ],
        )
        cache = self.cache(library)
        cache.refresh()

        # Move P1 from COLD0001 -> CNEW0001 and move P2 out of CDUPEMPT -> CDUPKEEP.
        # Note: collection versions on the server do NOT bump when only items change.
        library.upsert(make_item("P1", title="article one " * 3, collections=["CNEW0001"]))
        library.upsert(make_item("P2", title="article two " * 3, collections=["CDUPKEEP"]))
        library.calls.clear()

        self.assertEqual(cache.refresh(), "incremental")
        by_key = {col["key"]: col for col in cache.collections()}
        self.assertNotIn("numItems", by_key["COLD0001"].get("meta", {}))
        self.assertNotIn("numItems", by_key["CNEW0001"].get("meta", {}))
        self.assertNotIn("numItems", by_key["CDUPEMPT"].get("meta", {}))
        self.assertNotIn("numItems", by_key["CDUPKEEP"].get("meta", {}))

        # _collection_has_items must confirm via collection_items(limit=1) rather than trusting stale numItems=1
        self.assertFalse(zsync._collection_has_items(library, by_key["COLD0001"]))
        self.assertTrue(zsync._collection_has_items(library, by_key["CNEW0001"]))
        self.assertIn(("collection_items", "COLD0001", 1), library.calls)
        self.assertIn(("collection_items", "CNEW0001", 1), library.calls)

        # Verify merge_drive_renamed_collections and cleanup_empty_duplicate_zotero_collections both prune cleanly
        drive_root = os.path.join(self.dir, "drive_prune")
        os.makedirs(os.path.join(drive_root, "Pasta Antiga"), exist_ok=True)
        os.makedirs(os.path.join(drive_root, "Pasta Nova"), exist_ok=True)
        with open(os.path.join(drive_root, "Pasta Nova", "doc.pdf"), "wb") as handle:
            handle.write(b"%PDF-1.4")

        stats = {}
        with patch.object(zsync, "DUPLICATE_ACTIONS_LOG", os.path.join(self.dir, "actions.jsonl")), \
                patch.object(zsync, "get_library_cache", return_value=cache):
            merged = zsync.merge_drive_renamed_collections(
                library, cache.collections(), drive_root, {("COLD0001", "CNEW0001"): {"P1"}}, stats,
            )
            self.assertTrue(merged)
            self.assertEqual(stats["merged_drive_renamed_collections"], 1)

            cleaned = zsync.cleanup_empty_duplicate_zotero_collections(
                library, zsync.fetch_zotero_collections(library, refresh=True), stats,
            )
            self.assertTrue(cleaned)
            self.assertEqual(stats["deleted_empty_duplicate_collections"], 1)

        self.assertNotIn("COLD0001", library.collections_by_key)
        self.assertNotIn("CDUPEMPT", library.collections_by_key)
        self.assertIn("CNEW0001", library.collections_by_key)
        self.assertIn("CDUPKEEP", library.collections_by_key)

    def test_fetch_zotero_collections_uses_cache_and_falls_back_on_error(self):
        library = FakeLibrary([], [make_collection("C1", "Pesquisa", version=10)])
        cold_cache = self.cache(library)
        with patch.object(zsync, "get_library_cache", return_value=cold_cache):
            first = zsync.fetch_zotero_collections(library, refresh=False)
            self.assertEqual([c["key"] for c in first], ["C1"])
            self.assertEqual(library.calls.count("version"), 1)
            self.assertEqual(self.collection_fetches(library), [("collections", None)])

            library.calls.clear()
            second = zsync.fetch_zotero_collections(library, refresh=False, read_only=True)
            self.assertEqual([c["key"] for c in second], ["C1"])
            self.assertEqual(library.calls, [])

            third = zsync.fetch_zotero_collections(library, refresh=True, read_only=True)
            self.assertEqual([c["key"] for c in third], ["C1"])
            self.assertEqual(library.calls, ["version"])

        fallback_cols = [make_collection("FALLBACK", "Legacy")]
        library.calls.clear()
        with patch.object(zsync, "get_library_cache", side_effect=RuntimeError("broken cache")):
            library.collections_by_key = {"FALLBACK": fallback_cols[0]}
            result = zsync.fetch_zotero_collections(library)
        self.assertEqual([c["key"] for c in result], ["FALLBACK"])
        self.assertEqual(self.collection_fetches(library), [("collections", None)])

    def test_library_health_mode_on_unchanged_cache_makes_zero_collection_fetches(self):
        library = FakeLibrary(
            [make_item("A", title="article title " * 2, version=10, collections=["C1"])],
            [make_collection("C1", "Pesquisa", version=10, num_items=1)],
        )
        cache = self.cache(library)
        cache.refresh()
        library.calls.clear()

        with patch.object(zsync, "connect_zotero_client", return_value=library), \
                patch.object(zsync, "get_library_cache", return_value=cache), \
                patch("builtins.print"):
            zsync.run_library_health_mode()

        self.assertEqual(library.calls, ["version"])
        self.assertEqual(self.collection_fetches(library), [])

    def test_sync_steady_state_makes_zero_collection_fetches_and_mutations_use_incremental(self):
        import io
        from contextlib import ExitStack, redirect_stdout

        pdf_dir = os.path.join(self.dir, "drive_sync")
        local_dir = os.path.join(self.dir, "storage_sync")
        os.makedirs(os.path.join(pdf_dir, "Pesquisa"), exist_ok=True)
        os.makedirs(os.path.join(local_dir, "ATT_NEW"), exist_ok=True)
        for path in (
            os.path.join(pdf_dir, "Pesquisa", "b.pdf"),
            os.path.join(local_dir, "ATT_NEW", "b.pdf"),
        ):
            with open(path, "wb") as handle:
                handle.write(b"%PDF-1.4 steady-state test content")

        library = FakeLibrary(
            [
                make_item("NEW", title="newer article title " * 2, date_added="2026-01-01T00:00:00Z", version=10, collections=["C1"]),
                make_item("ATT_NEW", item_type="attachment", title="b.pdf", parent="NEW", date_added="2026-01-02T00:00:00Z", version=10),
            ],
            [
                make_collection("C1", "Pesquisa", version=10, num_items=1),
                make_collection("C_DEL", "Remover", version=10, num_items=0),
            ],
        )
        cache = self.cache(library)
        cache.refresh()

        def run_sync(*, mutate_on_rename=False):
            library.calls.clear()

            def fake_rename(zot, collections, *args, **kwargs):
                if not mutate_on_rename:
                    return False
                library.upsert_collection(make_collection("C1", "Pesquisa Renomeada", num_items=1))
                library.remove_collection_permanently("C_DEL")
                return True

            with ExitStack() as stack:
                for ctx in (
                    patch.object(zsync, "TARGET_FOLDER", pdf_dir),
                    patch.object(zsync, "LOCAL_COPY_DIR", local_dir),
                    patch.object(zsync, "ensure_single_instance"),
                    patch.object(zsync, "check_environment_requirements"),
                    patch.object(zsync, "connect_zotero_client", return_value=library),
                    patch.object(zsync, "get_library_cache", return_value=cache),
                    patch.object(zsync, "publish_sync_status"),
                    patch.object(zsync, "finalize_execution"),
                    patch.object(zsync, "preprocess_drive_duplicate_folders"),
                    patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                    patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                    patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                    patch.object(zsync, "reconcile_collection_folder_renames", side_effect=fake_rename),
                    patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                    patch.object(zsync, "ensure_unified_vault_collection_directories"),
                    patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                    patch.object(zsync, "probe_pdf_content_read", return_value=True),
                    patch.object(zsync, "materialize_zotero_attachments_to_drive"),
                    patch.object(zsync, "reconcile_drive_collection_paths"),
                    patch.object(zsync, "prune_superseded_collections", return_value=False),
                    patch.object(zsync, "web_cache_enabled", return_value=True),
                    patch.object(zsync, "reconcile_zotero_web_cache"),
                    patch.object(zsync, "write_folder_ledger_if_clean"),
                    redirect_stdout(io.StringIO()),
                ):
                    stack.enter_context(ctx)
                zsync.run_sync_mode()

        # Steady-state: 0 zot.collections() calls, 1 last_modified_version() check
        run_sync(mutate_on_rename=False)
        self.assertEqual(self.collection_fetches(library), [])
        self.assertEqual(library.calls.count("version"), 1)

        # Mutation run: incremental collections(since=10) only, no full pagination, C_DEL removed
        run_sync(mutate_on_rename=True)
        self.assertEqual(self.collection_fetches(library), [("collections", 10)])
        self.assertEqual([c["key"] for c in cache.collections()], ["C1"])
        self.assertEqual(cache.collections()[0]["data"]["name"], "Pesquisa Renomeada")


class BibliographicParentIndexCacheTests(LibraryCacheTestCase):
    def test_parent_index_memoizes_per_revision_copies_when_mutable_and_stays_in_memory(self):
        library = FakeLibrary([
            make_item("A", title="Comparative Analysis of Clinical Outcomes Part One", version=10),
            make_item("B", title="Short title", version=10),
        ])
        cache = self.cache(library)
        self.assertEqual(cache.refresh(), "full")

        with patch.object(
            zsync,
            "build_bibliographic_parent_index",
            wraps=zsync.build_bibliographic_parent_index,
        ) as build_spy:
            with patch.object(
                zsync.copy,
                "deepcopy",
                side_effect=AssertionError("deepcopy must not run for read_only=True"),
            ):
                ro1 = cache.bibliographic_parent_index(read_only=True)
                ro2 = cache.bibliographic_parent_index(read_only=True)
            self.assertIs(ro1, ro2)
            self.assertEqual([entry["key"] for entry in ro1], ["A"])
            self.assertEqual(build_spy.call_count, 1)

            copied = cache.bibliographic_parent_index(read_only=False)
            self.assertEqual(build_spy.call_count, 1)
            self.assertIsNot(copied, ro1)
            copied[0]["title"] = "mutated"
            copied[0]["item"]["data"]["title"] = "mutated item"
            self.assertEqual(cache.bibliographic_parent_index(read_only=True)[0]["title"], ro1[0]["title"])
            self.assertNotEqual(
                cache.bibliographic_parent_index(read_only=True)[0]["item"]["data"]["title"],
                "mutated item",
            )

        with open(self.path, encoding="utf-8") as handle:
            persisted = json.load(handle)
        self.assertNotIn("bibliographic_parent_index", persisted)
        self.assertNotIn("_views", persisted)

    def test_parent_index_deepcopy_isolates_lookup_maps_from_cached_index(self):
        title = "Comparative Analysis of Clinical Outcomes Part One"
        library = FakeLibrary([
            make_item("A", title=title, version=10),
        ])
        cache = self.cache(library)
        self.assertEqual(cache.refresh(), "full")

        cached_ro = cache.bibliographic_parent_index(read_only=True)
        copied = cache.bibliographic_parent_index(read_only=False)

        self.assertIsInstance(cached_ro, zsync.BibliographicParentIndex)
        self.assertIsInstance(copied, zsync.BibliographicParentIndex)
        self.assertIsNot(copied, cached_ro)
        self.assertIsNot(copied.by_exact_title, cached_ro.by_exact_title)
        self.assertIsNot(copied.by_prefix20, cached_ro.by_prefix20)
        self.assertIsNot(copied.by_token, cached_ro.by_token)
        self.assertIsNot(copied.by_length, cached_ro.by_length)

        norm_title = zsync.normalize_bibliographic_text(title)
        # Mutate copied entries and lookup maps aggressively
        copied[0]["title"] = "mutated title"
        copied.by_exact_title[norm_title][0]["key"] = "MUTATED_KEY"
        copied.by_exact_title.clear()
        copied.by_prefix20.clear()
        copied.by_token.clear()
        copied.by_length.clear()
        copied.clear()

        fresh_ro = cache.bibliographic_parent_index(read_only=True)
        self.assertIs(fresh_ro, cached_ro)
        self.assertEqual(len(fresh_ro), 1)
        self.assertEqual(fresh_ro[0]["key"], "A")
        self.assertEqual(fresh_ro[0]["title"], title)
        self.assertEqual(len(fresh_ro.by_exact_title[norm_title]), 1)
        self.assertEqual(fresh_ro.by_exact_title[norm_title][0]["key"], "A")
        self.assertEqual(len(fresh_ro.by_prefix20[norm_title[:20]]), 1)
        self.assertIn("comparative", fresh_ro.by_token)
        self.assertEqual(len(fresh_ro.by_length[len(norm_title)]), 1)

        matches = zsync.find_parent_candidates_for_pdf(f"{title}.pdf", fresh_ro)
        self.assertEqual([m["key"] for m in matches], ["A"])

    def test_parent_index_invalidates_on_incremental_full_and_load(self):
        library = FakeLibrary([
            make_item("A", title="First Bibliographic Article Title Over Twenty Chars", version=10),
        ])
        cache = self.cache(library)
        cache.refresh()

        with patch.object(
            zsync,
            "build_bibliographic_parent_index",
            wraps=zsync.build_bibliographic_parent_index,
        ) as build_spy:
            first = cache.bibliographic_parent_index(read_only=True)
            self.assertEqual([entry["key"] for entry in first], ["A"])
            self.assertEqual(build_spy.call_count, 1)

            # Incremental refresh bumps revision and invalidates cached parent index
            library.upsert(make_item("B", title="Second Bibliographic Article Title Over Twenty Chars"))
            self.assertEqual(cache.refresh(), "incremental")
            second = cache.bibliographic_parent_index(read_only=True)
            self.assertIsNot(second, first)
            self.assertEqual({entry["key"] for entry in second}, {"A", "B"})
            self.assertEqual(build_spy.call_count, 2)

            # Full refresh bumps revision and invalidates cached parent index
            library.upsert(make_item("C", title="Third Bibliographic Article Title Over Twenty Chars"))
            library.fail_incremental = True
            self.assertEqual(cache.refresh(), "full")
            third = cache.bibliographic_parent_index(read_only=True)
            self.assertIsNot(third, second)
            self.assertEqual({entry["key"] for entry in third}, {"A", "B", "C"})
            self.assertEqual(build_spy.call_count, 3)

            # _load bumps revision and clears cached parent index
            cache._load()
            self.assertNotIn("bibliographic_parent_index", cache._views)
            fourth = cache.bibliographic_parent_index(read_only=True)
            self.assertIsNot(fourth, third)
            self.assertEqual({entry["key"] for entry in fourth}, {"A", "B", "C"})
            self.assertEqual(build_spy.call_count, 4)

    def test_collect_bibliographic_parent_index_uses_cache_and_falls_back_on_error(self):
        library = FakeLibrary([
            make_item("A", title="Long Enough Bibliographic Title For Indexing One", version=10),
        ])
        cold_cache = self.cache(library)
        stats = {}
        with patch.object(zsync, "get_library_cache", return_value=cold_cache), \
                patch.object(
                    zsync,
                    "build_bibliographic_parent_index",
                    wraps=zsync.build_bibliographic_parent_index,
                ) as build_spy:
            first = zsync.collect_bibliographic_parent_index(library, stats, refresh=False, read_only=True)
            self.assertEqual([entry["key"] for entry in first], ["A"])
            self.assertEqual(stats["library_fetch_mode"], "full")
            self.assertEqual(build_spy.call_count, 1)

            library.calls.clear()
            second = zsync.collect_bibliographic_parent_index(library, stats, refresh=False, read_only=True)
            self.assertIs(second, first)
            self.assertEqual(library.calls, [])
            self.assertEqual(build_spy.call_count, 1)

            third = zsync.collect_bibliographic_parent_index(library, stats, refresh=True, read_only=True)
            self.assertIs(third, first)
            self.assertEqual(stats["library_fetch_mode"], "unchanged")
            self.assertEqual(library.calls, ["version"])
            self.assertEqual(build_spy.call_count, 1)

        fallback_items = [make_item("FB1", title="Fallback Bibliographic Title Long Enough To Index")]
        fallback_stats = {}
        with patch.object(zsync, "get_library_cache", side_effect=RuntimeError("snapshot broken")), \
                patch.object(zsync, "collect_all_bibliographic_items_full", return_value=fallback_items):
            fallback_index = zsync.collect_bibliographic_parent_index(library, fallback_stats)
        self.assertEqual([entry["key"] for entry in fallback_index], ["FB1"])
        self.assertEqual(fallback_stats["library_fetch_mode"], "fallback")

    def _run_sync_with_cache(self, library, cache, *, cleanup_side_effect=None):
        import io
        from contextlib import ExitStack, redirect_stdout

        pdf_dir = os.path.join(self.dir, "drive_parent_idx")
        local_dir = os.path.join(self.dir, "storage_parent_idx")
        os.makedirs(pdf_dir, exist_ok=True)
        os.makedirs(os.path.join(local_dir, "ATT_NEW"), exist_ok=True)
        for path in (
            os.path.join(pdf_dir, "b.pdf"),
            os.path.join(local_dir, "ATT_NEW", "b.pdf"),
        ):
            with open(path, "wb") as handle:
                handle.write(b"%PDF-1.4 parent index regression test")

        contexts = [
            patch.object(zsync, "TARGET_FOLDER", pdf_dir),
            patch.object(zsync, "LOCAL_COPY_DIR", local_dir),
            patch.object(zsync, "ensure_single_instance"),
            patch.object(zsync, "check_environment_requirements"),
            patch.object(zsync, "connect_zotero_client", return_value=library),
            patch.object(zsync, "get_library_cache", return_value=cache),
            patch.object(zsync, "publish_sync_status"),
            patch.object(zsync, "finalize_execution"),
            patch.object(zsync, "preprocess_drive_duplicate_folders"),
            patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
            patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
            patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
            patch.object(zsync, "fetch_zotero_collections", return_value=[]),
            patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
            patch.object(zsync, "ensure_drive_content_collections", return_value=False),
            patch.object(zsync, "ensure_unified_vault_collection_directories"),
            patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
            patch.object(zsync, "probe_pdf_content_read", return_value=True),
            patch.object(zsync, "materialize_zotero_attachments_to_drive"),
            patch.object(zsync, "reconcile_drive_collection_paths"),
            patch.object(zsync, "prune_superseded_collections", return_value=False),
            patch.object(zsync, "web_cache_enabled", return_value=False),
            patch.object(zsync, "write_folder_ledger_if_clean"),
            redirect_stdout(io.StringIO()),
        ]
        if cleanup_side_effect is not None:
            contexts.append(
                patch.object(
                    zsync,
                    "run_safe_bibliographic_duplicate_cleanup",
                    side_effect=cleanup_side_effect,
                )
            )
        with ExitStack() as stack:
            for ctx in contexts:
                stack.enter_context(ctx)
            build_spy = stack.enter_context(
                patch.object(
                    zsync,
                    "build_bibliographic_parent_index",
                    wraps=zsync.build_bibliographic_parent_index,
                )
            )
            zsync.run_sync_mode()
            return build_spy.call_count

    def test_steady_state_sync_builds_parent_index_at_most_once_per_revision(self):
        library = FakeLibrary([
            make_item("NEW", title="newer article title long enough to index", date_added="2026-01-01T00:00:00Z", version=10),
            make_item("ATT_NEW", item_type="attachment", title="b.pdf", parent="NEW", date_added="2026-01-02T00:00:00Z", version=10),
        ])
        cache = self.cache(library)
        cache.refresh()

        first_cycle_builds = self._run_sync_with_cache(library, cache)
        self.assertEqual(first_cycle_builds, 1)

        second_cycle_builds = self._run_sync_with_cache(library, cache)
        self.assertEqual(second_cycle_builds, 0)

    def test_dirty_sync_after_duplicate_cleanup_does_not_rebuild_parent_index_for_stale_tags(self):
        library = FakeLibrary([
            make_item("NEW", title="newer article title long enough to index", date_added="2026-01-01T00:00:00Z", version=10),
            make_item("ATT_NEW", item_type="attachment", title="b.pdf", parent="NEW", date_added="2026-01-02T00:00:00Z", version=10),
        ])
        cache = self.cache(library)
        cache.refresh()
        events = []

        real_build = zsync.build_bibliographic_parent_index

        def tracked_build(items):
            events.append("build_parent_index")
            return real_build(items)

        def dirty_cleanup(zot, stats, key_to_path, refresh=True):
            events.append("cleanup")
            library.upsert(
                make_item(
                    "NEW",
                    title="newer article title long enough to index updated",
                    date_added="2026-01-01T00:00:00Z",
                )
            )
            return True

        with patch.object(zsync, "build_bibliographic_parent_index", side_effect=tracked_build):
            self._run_sync_with_cache(library, cache, cleanup_side_effect=dirty_cleanup)

        # build_bibliographic_parent_index runs once before cleanup, and zero times after cleanup
        # even though cleanup mutated the library and triggered a cache refresh before stale-tag clearing.
        self.assertEqual(events, ["build_parent_index", "cleanup"])

    def test_cache_has_snapshot_prefers_method_and_falls_back_to_loaded_flag(self):
        class WithMethod:
            def __init__(self, ready: bool):
                self._ready = ready
                self._loaded = not ready

            def has_snapshot(self) -> bool:
                return self._ready

        class LegacyMock:
            def __init__(self, loaded: bool):
                self._loaded = loaded

        class BareMock:
            pass

        self.assertTrue(zsync._cache_has_snapshot(WithMethod(True)))
        self.assertFalse(zsync._cache_has_snapshot(WithMethod(False)))
        self.assertTrue(zsync._cache_has_snapshot(LegacyMock(True)))
        self.assertFalse(zsync._cache_has_snapshot(LegacyMock(False)))
        self.assertFalse(zsync._cache_has_snapshot(BareMock()))

    def test_get_loaded_library_cache_refreshes_cold_and_skips_warm_when_refresh_false(self):
        library = FakeLibrary([
            make_item("A", title="Long Enough Bibliographic Title For Cache Helper", version=10),
        ])
        cold_cache = self.cache(library)

        with patch.object(zsync, "get_library_cache", return_value=cold_cache):
            first = zsync._get_loaded_library_cache(library, refresh=False)
            self.assertIs(first, cold_cache)
            self.assertEqual(library.calls.count("version"), 1)

            second = zsync._get_loaded_library_cache(library, refresh=False)
            self.assertIs(second, cold_cache)
            self.assertEqual(library.calls.count("version"), 1)

            third = zsync._get_loaded_library_cache(library, refresh=True)
            self.assertIs(third, cold_cache)
            self.assertEqual(library.calls.count("version"), 2)

    def test_resolve_bibliographic_parent_index_never_refreshes_cold_cache(self):
        items = [make_item("A", title="Long Enough Bibliographic Title For Non Refresh", version=10)]
        library = FakeLibrary(items)
        cold_cache = self.cache(library)
        stats = {"library_fetch_mode": "full"}

        with patch.object(zsync, "get_library_cache", return_value=cold_cache), \
                patch.object(cold_cache, "refresh", side_effect=AssertionError("refresh must not be called")):
            resolved = zsync._resolve_bibliographic_parent_index(library, stats, items)

        self.assertEqual([entry["key"] for entry in resolved], ["A"])


class DeferredPersistenceAndScopedInvalidationTests(LibraryCacheTestCase):
    def _build_sync_fixture(self, *, drive_pdf_bytes=b"%PDF-1.4 same", local_pdf_bytes=b"%PDF-1.4 same"):
        pdf_dir = os.path.join(self.dir, "drive_deferred")
        local_dir = os.path.join(self.dir, "storage_deferred")
        os.makedirs(pdf_dir, exist_ok=True)
        os.makedirs(os.path.join(local_dir, "ATTNEW01"), exist_ok=True)
        with open(os.path.join(pdf_dir, "b.pdf"), "wb") as handle:
            handle.write(drive_pdf_bytes)
        with open(os.path.join(local_dir, "ATTNEW01", "b.pdf"), "wb") as handle:
            handle.write(local_pdf_bytes)

        att_new = make_item(
            "ATTNEW01",
            item_type="attachment",
            title="b.pdf",
            parent="PARNEW01",
            date_added="2026-01-02T00:00:00Z",
            version=10,
        )
        att_new["data"].update({
            "filename": "b.pdf",
            "contentType": "application/pdf",
            "linkMode": "imported_file",
        })
        library = FakeLibrary(
            [
                make_item("PARNEW01", title="newer article title long enough to index", date_added="2026-01-01T00:00:00Z", version=10),
                att_new,
            ],
            [
                make_collection("COLNEW01", "Pesquisa", version=10, num_items=1),
            ],
        )
        cache = self.cache(library)
        cache.refresh()
        return pdf_dir, local_dir, library, cache

    def test_deferred_persistence_coalesces_refreshes_and_preserves_standalone_immediate_save(self):
        library = FakeLibrary([make_item("A", title="article alpha " * 2, version=10)])
        cache = self.cache(library)

        with patch.object(cache, "_save", wraps=cache._save) as save_spy:
            # Standalone refresh outside deferred mode persists immediately
            self.assertEqual(cache.refresh(), "full")
            self.assertEqual(save_spy.call_count, 1)
            self.assertFalse(cache._dirty_on_disk)

            # Unchanged refresh inside deferred mode writes zero times
            with cache.deferred_persistence():
                self.assertTrue(cache.defer_saves)
                self.assertEqual(cache.refresh(), "unchanged")
                self.assertFalse(cache._dirty_on_disk)
                self.assertFalse(cache.flush())
            self.assertFalse(cache.defer_saves)
            self.assertEqual(save_spy.call_count, 1)

            # Multiple incremental and full refreshes inside deferred mode write once on exit
            with cache.deferred_persistence():
                library.upsert(make_item("B", title="article beta " * 2))
                self.assertEqual(cache.refresh(), "incremental")
                library.upsert(make_item("C", title="article gamma " * 2))
                self.assertEqual(cache.refresh(), "incremental")
                library.version = 5
                self.assertEqual(cache.refresh(), "full")
                self.assertTrue(cache._dirty_on_disk)
                self.assertEqual(save_spy.call_count, 1)

            self.assertFalse(cache.defer_saves)
            self.assertFalse(cache._dirty_on_disk)
            self.assertEqual(save_spy.call_count, 2)

        with open(self.path, encoding="utf-8") as handle:
            persisted = json.load(handle)
        self.assertEqual(persisted["version"], 5)
        self.assertEqual(set(persisted["items"]), {"A", "B", "C"})

    def test_deferred_persistence_flushes_dirty_state_on_exception(self):
        library = FakeLibrary([make_item("A", title="article alpha " * 2, version=10)])
        cache = self.cache(library)
        cache.refresh()

        with patch.object(cache, "_save", wraps=cache._save) as save_spy:
            with self.assertRaisesRegex(RuntimeError, "simulated abort"):
                with cache.deferred_persistence():
                    library.upsert(make_item("B", title="article beta " * 2))
                    self.assertEqual(cache.refresh(), "incremental")
                    self.assertEqual(save_spy.call_count, 0)
                    raise RuntimeError("simulated abort")

            self.assertFalse(cache.defer_saves)
            self.assertFalse(cache._dirty_on_disk)
            self.assertEqual(save_spy.call_count, 1)

        with open(self.path, encoding="utf-8") as handle:
            persisted = json.load(handle)
        self.assertEqual(set(persisted["items"]), {"A", "B"})

    def test_sync_cycle_saves_snapshot_at_most_once_on_mutations_zero_on_steady_state_and_flushes_on_abort(self):
        import io
        from contextlib import ExitStack, redirect_stdout

        pdf_dir, local_dir, library, cache = self._build_sync_fixture()

        def run_sync(*, extra_patches=()):
            with ExitStack() as stack:
                for ctx in (
                    patch.object(zsync, "TARGET_FOLDER", pdf_dir),
                    patch.object(zsync, "LOCAL_COPY_DIR", local_dir),
                    patch.object(zsync, "ensure_single_instance"),
                    patch.object(zsync, "check_environment_requirements"),
                    patch.object(zsync, "connect_zotero_client", return_value=library),
                    patch.object(zsync, "get_library_cache", return_value=cache),
                    patch.object(zsync, "publish_sync_status"),
                    patch.object(zsync, "finalize_execution"),
                    patch.object(zsync, "preprocess_drive_duplicate_folders"),
                    patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                    patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                    patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                    patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
                    patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                    patch.object(zsync, "ensure_unified_vault_collection_directories"),
                    patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                    patch.object(zsync, "probe_pdf_content_read", return_value=True),
                    patch.object(zsync, "materialize_zotero_attachments_to_drive"),
                    patch.object(zsync, "reconcile_drive_collection_paths"),
                    patch.object(zsync, "prune_superseded_collections", return_value=False),
                    patch.object(zsync, "web_cache_enabled", return_value=False),
                    patch.object(zsync, "write_folder_ledger_if_clean"),
                    redirect_stdout(io.StringIO()),
                    *extra_patches,
                ):
                    stack.enter_context(ctx)
                zsync.run_sync_mode()

        # 1) Steady-state sync: 0 snapshot disk writes
        with patch.object(cache, "_save", wraps=cache._save) as save_spy:
            run_sync()
            self.assertEqual(save_spy.call_count, 0)

        # 2) Multi-phase mutating sync (4 incremental refreshes): 0 mid-sync saves, 1 flush on exit
        mid_sync_save_counts = []

        def mutate_standalone(zot, attachments, stats):
            library.upsert(make_item("ATTNEW01", item_type="attachment", title="b.pdf", parent="PARNEW01", date_added="2026-01-02T00:00:00Z"))
            return True

        def mutate_canonical(zot, attachments, parent_items_by_key, stats, **kwargs):
            mid_sync_save_counts.append(save_spy.call_count)
            library.upsert(make_item("ATTEXT01", item_type="attachment", title="extra.pdf", parent="PARNEW01", date_added="2026-01-03T00:00:00Z"))
            return True

        def mutate_collections(zot, collections, *args, **kwargs):
            mid_sync_save_counts.append(save_spy.call_count)
            library.upsert_collection(make_collection("COLNEW01", "Pesquisa Atualizada", num_items=1))
            return True

        def mutate_cleanup(zot, stats, key_to_path, refresh=True):
            mid_sync_save_counts.append(save_spy.call_count)
            library.upsert(make_item("PARNEW01", title="newer article title long enough to index v2", date_added="2026-01-01T00:00:00Z"))
            return True

        with patch.object(cache, "_save", wraps=cache._save) as save_spy:
            run_sync(
                extra_patches=(
                    patch.object(zsync, "normalize_standalone_attachment_names", side_effect=mutate_standalone),
                    patch.object(zsync, "enforce_attachment_metadata_filenames", side_effect=mutate_canonical),
                    patch.object(zsync, "reconcile_collection_folder_renames", side_effect=mutate_collections),
                    patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", side_effect=mutate_cleanup),
                )
            )
            self.assertEqual(mid_sync_save_counts, [0, 0, 0])
            self.assertEqual(save_spy.call_count, 1)

        with open(self.path, encoding="utf-8") as handle:
            persisted = json.load(handle)
        self.assertEqual(persisted["version"], library.version)
        self.assertIn("ATTEXT01", persisted["items"])

        # 3) Aborted sync after early mutation still flushes dirty snapshot once
        def mutate_then_abort(zot, attachments, stats):
            library.upsert(make_item("ATTABT01", item_type="attachment", title="abort.pdf", parent="PARNEW01", date_added="2026-01-04T00:00:00Z"))
            return True

        def raise_abort(*args, **kwargs):
            raise zsync.SyncAbortError("forced abort", stage="test")

        with patch.object(cache, "_save", wraps=cache._save) as save_spy:
            with self.assertRaises(SystemExit):
                run_sync(
                    extra_patches=(
                        patch.object(zsync, "normalize_standalone_attachment_names", side_effect=mutate_then_abort),
                        patch.object(zsync, "enforce_attachment_metadata_filenames", side_effect=raise_abort),
                    )
                )
            self.assertEqual(save_spy.call_count, 1)

        with open(self.path, encoding="utf-8") as handle:
            persisted_abort = json.load(handle)
        self.assertIn("ATTABT01", persisted_abort["items"])

    def test_post_metadata_re_evaluation_coalesces_attachment_and_bibliographic_refresh(self):
        import io
        from contextlib import ExitStack, redirect_stdout

        pdf_dir, local_dir, library, cache = self._build_sync_fixture(
            drive_pdf_bytes=b"%PDF-1.4 updated content in drive",
            local_pdf_bytes=b"%PDF-1.4 stale content in storage",
        )
        version_calls_during_re_eval = []

        def fake_re_eval(*args, **kwargs):
            version_calls_during_re_eval.append(("before", library.calls.count("version")))
            library.upsert(
                make_item("PARNEW01", title="re-evaluated title long enough to index", date_added="2026-01-01T00:00:00Z")
            )
            return True

        def spy_no_ocr(*args, **kwargs):
            version_calls_during_re_eval.append(("after", library.calls.count("version")))
            return []

        library.calls.clear()
        with ExitStack() as stack:
            for ctx in (
                patch.object(zsync, "TARGET_FOLDER", pdf_dir),
                patch.object(zsync, "LOCAL_COPY_DIR", local_dir),
                patch.object(zsync, "HASH_CACHE", {}),
                patch.object(zsync, "ensure_single_instance"),
                patch.object(zsync, "check_environment_requirements"),
                patch.object(zsync, "connect_zotero_client", return_value=library),
                patch.object(zsync, "get_library_cache", return_value=cache),
                patch.object(zsync, "publish_sync_status"),
                patch.object(zsync, "finalize_execution"),
                patch.object(zsync, "preprocess_drive_duplicate_folders"),
                patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
                patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                patch.object(zsync, "ensure_unified_vault_collection_directories"),
                patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                patch.object(zsync, "probe_pdf_content_read", return_value=True),
                patch.object(zsync, "re_evaluate_updated_content_metadata", side_effect=fake_re_eval),
                patch.object(zsync, "sync_no_ocr_tags", side_effect=spy_no_ocr),
                patch.object(zsync, "materialize_zotero_attachments_to_drive"),
                patch.object(zsync, "reconcile_drive_collection_paths"),
                patch.object(zsync, "prune_superseded_collections", return_value=False),
                patch.object(zsync, "web_cache_enabled", return_value=False),
                patch.object(zsync, "write_folder_ledger_if_clean"),
                redirect_stdout(io.StringIO()),
            ):
                stack.enter_context(ctx)
            zsync.run_sync_mode()

        self.assertEqual(len(version_calls_during_re_eval), 2)
        before_count = version_calls_during_re_eval[0][1]
        after_count = version_calls_during_re_eval[1][1]
        # collect_all_attachments(refresh=True) + collect_all_bibliographic_items(refresh=False) -> 1 version check
        self.assertEqual(after_count - before_count, 1)

    def test_scoped_view_invalidation_keeps_unrelated_views_and_full_or_load_clears_all(self):
        library = FakeLibrary(
            [
                make_item("BIB1", title="First Bibliographic Article Title Over Twenty Chars", date_added="2026-01-01T00:00:00Z", version=10),
                make_item("UNTITLED1", title="", date_added="2026-01-02T00:00:00Z", version=10),
                make_item("ATT1", item_type="attachment", title="a.pdf", parent="BIB1", date_added="2026-01-03T00:00:00Z", version=10),
            ],
            [
                make_collection("C1", "Tema Um", version=10, num_items=1),
            ],
        )
        cache = self.cache(library)
        cache.refresh()

        att_v0 = cache.attachments(read_only=True)
        bib_v0 = cache.bibliographic_items(read_only=True)
        bib_u_v0 = cache.bibliographic_items(read_only=True, include_untitled=True)
        idx_v0 = cache.bibliographic_parent_index(read_only=True)
        all_v0 = cache.all_items(read_only=True)
        col_v0 = cache.collections(read_only=True)

        # 1) Collection-only incremental update: only `collections` view is invalidated
        library.upsert_collection(make_collection("C2", "Tema Dois", num_items=0))
        with patch.object(zsync.ZoteroLibraryCache, "_sort_items", wraps=zsync.ZoteroLibraryCache._sort_items) as sort_spy, \
                patch.object(zsync, "build_bibliographic_parent_index", wraps=zsync.build_bibliographic_parent_index) as idx_spy:
            self.assertEqual(cache.refresh(), "incremental")
            self.assertIs(cache.attachments(read_only=True), att_v0)
            self.assertIs(cache.bibliographic_items(read_only=True), bib_v0)
            self.assertIs(cache.bibliographic_items(read_only=True, include_untitled=True), bib_u_v0)
            self.assertIs(cache.bibliographic_parent_index(read_only=True), idx_v0)
            self.assertIs(cache.all_items(read_only=True), all_v0)
            col_v1 = cache.collections(read_only=True)
            self.assertIsNot(col_v1, col_v0)
            self.assertEqual([c["key"] for c in col_v1], ["C1", "C2"])
            sort_spy.assert_not_called()
            idx_spy.assert_not_called()

        # 2) Attachment-only incremental update (no collection change): bibliographic & collections views survive
        library.upsert(make_item("ATT2", item_type="attachment", title="b.pdf", parent="BIB1", date_added="2026-01-04T00:00:00Z"))
        with patch.object(zsync.ZoteroLibraryCache, "_sort_items", wraps=zsync.ZoteroLibraryCache._sort_items) as sort_spy, \
                patch.object(zsync, "build_bibliographic_parent_index", wraps=zsync.build_bibliographic_parent_index) as idx_spy:
            self.assertEqual(cache.refresh(), "incremental")
            att_v1 = cache.attachments(read_only=True)
            self.assertIsNot(att_v1, att_v0)
            self.assertEqual([i["key"] for i in att_v1], ["ATT2", "ATT1"])
            self.assertIs(cache.bibliographic_items(read_only=True), bib_v0)
            self.assertIs(cache.bibliographic_items(read_only=True, include_untitled=True), bib_u_v0)
            self.assertIs(cache.bibliographic_parent_index(read_only=True), idx_v0)
            self.assertIs(cache.collections(read_only=True), col_v1)
            all_v1 = cache.all_items(read_only=True)
            self.assertIsNot(all_v1, all_v0)
            self.assertEqual(sort_spy.call_count, 2)  # attachments + all_items only
            idx_spy.assert_not_called()

        # 3) Attachment-only update that changes collection membership invalidates `collections` meta.numItems too
        library.upsert(make_item("ATT2", item_type="attachment", title="b.pdf", parent="BIB1", date_added="2026-01-04T00:00:00Z", collections=["C1"]))
        self.assertEqual(cache.refresh(), "incremental")
        self.assertIs(cache.bibliographic_items(read_only=True), bib_v0)
        self.assertIs(cache.bibliographic_parent_index(read_only=True), idx_v0)
        col_v2 = cache.collections(read_only=True)
        self.assertIsNot(col_v2, col_v1)
        c1_after = {c["key"]: c for c in col_v2}["C1"]
        self.assertNotIn("numItems", c1_after.get("meta", {}))

        # 4) Bibliographic-only incremental update: `attachments` view survives
        att_v2 = cache.attachments(read_only=True)
        library.upsert(make_item("BIB2", title="Second Bibliographic Article Title Over Twenty Chars", date_added="2026-01-05T00:00:00Z"))
        self.assertEqual(cache.refresh(), "incremental")
        self.assertIs(cache.attachments(read_only=True), att_v2)
        self.assertIsNot(cache.bibliographic_items(read_only=True), bib_v0)
        self.assertIsNot(cache.bibliographic_parent_index(read_only=True), idx_v0)

        # 5) Full reload and _load() invalidate every cached view
        library.version = 1
        self.assertEqual(cache.refresh(), "full")
        self.assertEqual(cache._views, {})
        cache.attachments(read_only=True)
        cache.bibliographic_items(read_only=True)
        cache.collections(read_only=True)
        cache._load()
        self.assertEqual(cache._views, {})


if __name__ == "__main__":
    unittest.main()
