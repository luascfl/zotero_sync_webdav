import random
import tempfile
import unittest
from operator import itemgetter
from pathlib import Path

import zotero_sync_webdav as zsync


def _reference_select_recent_web_cache_candidates(
    candidates: list[dict],
    budget_bytes: int,
) -> tuple[list[dict], int]:
    selected: list[dict] = []
    selected_bytes = 0
    for candidate in sorted(
        candidates,
        key=itemgetter("date_added", "source_attachment_key"),
        reverse=True,
    ):
        size_bytes = candidate["size_bytes"]
        if size_bytes <= 0 or size_bytes > budget_bytes:
            continue
        if selected_bytes + size_bytes > budget_bytes:
            continue
        selected.append(candidate)
        selected_bytes += size_bytes
    return selected, selected_bytes


class WebCachePolicyTests(unittest.TestCase):
    def test_selects_most_recent_candidates_within_budget(self):
        candidates = [
            {"source_attachment_key": "new", "date_added": "2026-09-03T00:00:00Z", "size_bytes": 80},
            {"source_attachment_key": "middle", "date_added": "2026-09-02T00:00:00Z", "size_bytes": 50},
            {"source_attachment_key": "old", "date_added": "2026-09-01T00:00:00Z", "size_bytes": 40},
        ]

        selected, selected_bytes = zsync.select_recent_web_cache_candidates(
            candidates, 120
        )

        self.assertEqual([item["source_attachment_key"] for item in selected], ["new", "old"])
        self.assertEqual(selected_bytes, 120)

    def test_skips_candidate_larger_than_budget(self):
        candidates = [
            {"source_attachment_key": "oversized", "date_added": "2026-09-03T00:00:00Z", "size_bytes": 121},
            {"source_attachment_key": "fits", "date_added": "2026-09-02T00:00:00Z", "size_bytes": 120},
        ]

        selected, selected_bytes = zsync.select_recent_web_cache_candidates(
            candidates, 120
        )

        self.assertEqual([item["source_attachment_key"] for item in selected], ["fits"])
        self.assertEqual(selected_bytes, 120)

    def test_handles_empty_candidates_and_non_positive_budget(self):
        candidates = [
            {"source_attachment_key": "a", "date_added": "2026-09-03T00:00:00Z", "size_bytes": 10},
        ]

        self.assertEqual(zsync.select_recent_web_cache_candidates([], 100), ([], 0))
        self.assertEqual(zsync.select_recent_web_cache_candidates(candidates, 0), ([], 0))
        self.assertEqual(zsync.select_recent_web_cache_candidates(candidates, -50), ([], 0))

    def test_skips_zero_and_negative_sizes(self):
        candidates = [
            {"source_attachment_key": "zero", "date_added": "2026-09-04T00:00:00Z", "size_bytes": 0},
            {"source_attachment_key": "negative", "date_added": "2026-09-03T00:00:00Z", "size_bytes": -15},
            {"source_attachment_key": "valid", "date_added": "2026-09-02T00:00:00Z", "size_bytes": 25},
        ]

        selected, selected_bytes = zsync.select_recent_web_cache_candidates(
            candidates, 100
        )

        self.assertEqual([item["source_attachment_key"] for item in selected], ["valid"])
        self.assertEqual(selected_bytes, 25)

    def test_preserves_timsort_stability_on_duplicate_keys_across_batches(self):
        candidates = [
            {
                "source_attachment_key": "same-key",
                "date_added": "2026-09-03T00:00:00Z",
                "size_bytes": 10,
                "seq": index,
            }
            for index in range(80)
        ]
        # Make item 31 (last in first k=32 batch) and item 32 (first in pruned pool)
        # share the exact same (date_added, source_attachment_key), and give earlier
        # items varying sizes so tie-break order is observable.
        for index in range(0, 80, 5):
            candidates[index]["size_bytes"] = 17
        original_order = list(candidates)

        selected, selected_bytes = zsync.select_recent_web_cache_candidates(
            candidates, 500
        )
        expected, expected_bytes = _reference_select_recent_web_cache_candidates(
            original_order, 500
        )

        self.assertEqual(candidates, original_order)
        self.assertEqual([item["seq"] for item in selected], [item["seq"] for item in expected])
        self.assertEqual(selected_bytes, expected_bytes)

    def test_multi_round_pruning_and_k_doubling_matches_reference(self):
        rng = random.Random(20260903)
        # 1,200 candidates with many small items to force multiple k-doubling rounds
        # (32 -> 64 -> 128 -> 256 -> direct sort), plus invalid sizes and ties.
        candidates = []
        for index in range(1200):
            if index % 47 == 0:
                size_bytes = 0
            elif index % 53 == 0:
                size_bytes = -10
            elif index % 29 == 0:
                size_bytes = 500_000
            else:
                size_bytes = rng.randint(10, 200)
            candidates.append(
                {
                    "source_attachment_key": f"att-{index % 150:04d}",
                    "date_added": f"2026-01-{(index % 28) + 1:02d}T{index % 12:02d}:00:00Z",
                    "size_bytes": size_bytes,
                    "seq": index,
                }
            )
        original_snapshot = list(candidates)

        for budget in (500, 5_000, 45_000, 120_000):
            selected, selected_bytes = zsync.select_recent_web_cache_candidates(
                candidates, budget
            )
            expected, expected_bytes = _reference_select_recent_web_cache_candidates(
                original_snapshot, budget
            )
            self.assertEqual(candidates, original_snapshot)
            self.assertEqual([item["seq"] for item in selected], [item["seq"] for item in expected])
            self.assertEqual(selected_bytes, expected_bytes)

    def test_early_exit_when_remaining_smaller_than_min_unseen(self):
        candidates = [
            {
                "source_attachment_key": f"att-{index:04d}",
                "date_added": f"2026-02-{(index % 28) + 1:02d}T{index % 24:02d}:00:00Z",
                "size_bytes": 100 + (index % 50),
                "seq": index,
            }
            for index in range(500)
        ]
        # Budget fits 5 items (~500 bytes), leaving < 100 bytes so round 1 exits early.
        selected, selected_bytes = zsync.select_recent_web_cache_candidates(
            candidates, 560
        )
        expected, expected_bytes = _reference_select_recent_web_cache_candidates(
            candidates, 560
        )

        self.assertEqual([item["seq"] for item in selected], [item["seq"] for item in expected])
        self.assertEqual(selected_bytes, expected_bytes)

    def test_existing_group_storage_file_counts_as_cache_upload(self):
        self.assertTrue(zsync.web_cache_upload_succeeded({"success": [{}]}))
        self.assertTrue(zsync.web_cache_upload_succeeded({"unchanged": [{}]}))
        self.assertFalse(zsync.web_cache_upload_succeeded({"failure": [{}]}))

    def test_upload_uses_basename_with_source_parent_directory(self):
        calls = {}

        class FakeCache:
            @staticmethod
            def _attachment_template(item_type):
                calls["item_type"] = item_type
                return {}

        class FakeUpload:
            def __init__(self, cache_zot, payload, parentid, basedir):
                calls["cache_zot"] = cache_zot
                calls["payload"] = payload
                calls["parentid"] = parentid
                calls["basedir"] = basedir

            @staticmethod
            def upload():
                return {"success": [{}]}

        original_upload = zsync.zotero.Zupload
        zsync.zotero.Zupload = FakeUpload
        try:
            result = zsync.upload_web_cache_attachment(
                FakeCache(), "/source/nested/recent.pdf", "CACHEPARENT"
            )
        finally:
            zsync.zotero.Zupload = original_upload

        self.assertEqual(result, {"success": [{}]})
        self.assertEqual(calls["item_type"], "imported_file")
        self.assertEqual(calls["payload"][0]["title"], "recent.pdf")
        self.assertEqual(calls["payload"][0]["filename"], "recent.pdf")
        self.assertEqual(calls["parentid"], "CACHEPARENT")
        self.assertEqual(calls["basedir"], Path("/source/nested"))

    def test_candidates_require_existing_local_pdf(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = Path(temp_dir) / "available.pdf"
            pdf_path.write_bytes(b"pdf")
            available = {
                "key": "available",
                "data": {
                    "key": "available",
                    "itemType": "attachment",
                    "contentType": "application/pdf",
                    "filename": pdf_path.name,
                    "path": str(pdf_path),
                    "dateAdded": "2026-09-02T00:00:00Z",
                },
            }
            unavailable = {
                "key": "missing",
                "data": {
                    "key": "missing",
                    "itemType": "attachment",
                    "contentType": "application/pdf",
                    "filename": "missing.pdf",
                    "path": "file:///does/not/exist/missing.pdf",
                    "dateAdded": "2026-09-03T00:00:00Z",
                },
            }

            original_target = zsync.TARGET_FOLDER
            zsync.TARGET_FOLDER = temp_dir
            try:
                candidates = zsync.build_web_cache_candidates([available, unavailable], {})
            finally:
                zsync.TARGET_FOLDER = original_target

        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["source_attachment_key"], "available")
        self.assertEqual(candidates[0]["size_bytes"], 3)

    def test_reconciliation_removes_only_marked_stale_cache_items(self):
        selected = [
            {
                "source_attachment_key": "current",
                "source_md5": "current-md5",
            }
        ]
        current = {
            "key": "cache-current",
            "data": {
                "extra": (
                    "Zotero Sync Web Cache source attachment: current\n"
                    "Zotero Sync Web Cache source MD5: current-md5"
                )
            },
        }
        stale = {
            "key": "cache-stale",
            "data": {
                "extra": (
                    "Zotero Sync Web Cache source attachment: old\n"
                    "Zotero Sync Web Cache source MD5: old-md5"
                )
            },
        }
        unmarked = {"key": "manual", "data": {"extra": "manual item"}}

        additions, removals = zsync.plan_web_cache_reconciliation(
            selected, [current, stale, unmarked]
        )

        self.assertEqual(additions, [])
        self.assertEqual([item["key"] for item in removals], ["cache-stale"])


if __name__ == "__main__":
    unittest.main()
