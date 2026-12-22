import os
import random
import tempfile
import threading
import time
import types
import unittest
from operator import itemgetter
from pathlib import Path
from unittest.mock import patch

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


class _CountingFakeZotero:
    """Fake thread-safe Zotero client tracking metadata write batches and versions."""

    def __init__(
        self,
        *,
        cached_parents: list[dict] | None = None,
        initial_version: int = 100,
        fail_batch_delete_once: bool = False,
        fail_single_delete_keys: set[str] | None = None,
        fail_create_indices: set[int] | None = None,
        return_successful_items: bool = True,
    ) -> None:
        self.cached_parents = list(cached_parents or [])
        self.library_version = initial_version
        self.fail_batch_delete_once = fail_batch_delete_once
        self.fail_single_delete_keys = set(fail_single_delete_keys or set())
        self.fail_create_indices = set(fail_create_indices or set())
        self.return_successful_items = return_successful_items

        self.lock = threading.Lock()
        self.delete_calls: list[dict] = []
        self.create_calls: list[dict] = []
        self.item_calls: list[str] = []
        self.created_items_by_key: dict[str, dict] = {}
        self.deleted_keys: list[str] = []
        self.client_instances: list[_CountingFakeClient] = []
        self._next_id = 0

    def make_client(self, *args, **kwargs):
        client = _CountingFakeClient(self, args=args, kwargs=kwargs)
        with self.lock:
            self.client_instances.append(client)
        return client


class _CountingFakeClient:
    def __init__(self, state: _CountingFakeZotero, *, args=(), kwargs=None) -> None:
        self.state = state
        self.args = args
        self.kwargs = kwargs or {}
        self.request = types.SimpleNamespace(
            headers={"Last-Modified-Version": str(state.library_version)}
        )
        self.backoff_until = 0.0
        self.closed = False
        self.client = types.SimpleNamespace(close=self._close)

    def _close(self) -> None:
        self.closed = True

    def _set_backoff(self, duration) -> None:
        self.backoff_until = time.time() + float(duration)

    def _check_backoff(self) -> None:
        return None

    def top(self, **kwargs):
        start = kwargs.get("start", 0)
        limit = kwargs.get("limit", 100)
        with self.state.lock:
            self.request = types.SimpleNamespace(
                headers={"Last-Modified-Version": str(self.state.library_version)}
            )
            return self.state.cached_parents[start : start + limit]

    def last_modified_version(self) -> int:
        with self.state.lock:
            return self.state.library_version

    def delete_item(self, payload, last_modified=None):
        with self.state.lock:
            is_batch = isinstance(payload, list)
            keys = [p["key"] for p in payload] if is_batch else [payload["key"]]
            self.state.delete_calls.append(
                {
                    "is_batch": is_batch,
                    "count": len(keys),
                    "keys": keys,
                    "last_modified": last_modified,
                }
            )
            if is_batch:
                if last_modified is not None and int(last_modified) != self.state.library_version:
                    raise zsync.zotero_errors.PreConditionFailedError(
                        f"Version mismatch: sent {last_modified}, current {self.state.library_version}"
                    )
                if self.state.fail_batch_delete_once:
                    self.state.fail_batch_delete_once = False
                    raise zsync.zotero_errors.PreConditionFailedError("Simulated batch conflict")
            else:
                if keys[0] in self.state.fail_single_delete_keys:
                    raise RuntimeError(f"Simulated single delete failure for {keys[0]}")

            self.state.library_version += 1
            self.state.deleted_keys.extend(keys)
            self.request = types.SimpleNamespace(
                headers={"Last-Modified-Version": str(self.state.library_version)}
            )
            return True

    def create_items(self, payload, parentid=None, last_modified=None, timeout=None):
        with self.state.lock:
            self.state.create_calls.append(
                {
                    "count": len(payload),
                    "timeout": timeout,
                }
            )
            self.state.library_version += 1
            success = {}
            successful = {}
            failed = {}
            for idx, item in enumerate(payload):
                global_idx = self.state._next_id
                self.state._next_id += 1
                if global_idx in self.state.fail_create_indices:
                    failed[str(idx)] = {"code": 400, "message": f"invalid item {global_idx}"}
                    continue
                key = f"CREATED{global_idx:04d}"
                success[str(idx)] = key
                created_obj = {
                    "key": key,
                    "version": self.state.library_version,
                    "data": dict(item, key=key, version=self.state.library_version),
                }
                self.state.created_items_by_key[key] = created_obj
                if self.state.return_successful_items:
                    successful[str(idx)] = created_obj
            self.request = types.SimpleNamespace(
                headers={"Last-Modified-Version": str(self.state.library_version)}
            )
            response = {"success": success, "failed": failed}
            if self.state.return_successful_items:
                response["successful"] = successful
            return response

    def item(self, key: str):
        with self.state.lock:
            self.state.item_calls.append(key)
            return self.state.created_items_by_key[key]


def _make_candidates(count: int, temp_dir: Path) -> list[dict]:
    candidates = []
    for idx in range(count):
        pdf_path = temp_dir / f"doc-{idx:03d}.pdf"
        pdf_path.write_bytes(b"%PDF-1.4\n")
        candidates.append(
            {
                "source_attachment_key": f"SRC{idx:04d}",
                "source_parent_key": f"PAR{idx:04d}",
                "source_attachment": {
                    "key": f"SRC{idx:04d}",
                    "data": {
                        "key": f"SRC{idx:04d}",
                        "itemType": "attachment",
                        "contentType": "application/pdf",
                        "filename": pdf_path.name,
                        "dateAdded": f"2026-09-{(idx % 28) + 1:02d}T00:00:00Z",
                    },
                },
                "source_parent": {
                    "key": f"PAR{idx:04d}",
                    "data": {"itemType": "journalArticle", "title": f"Paper {idx}"},
                },
                "local_path": str(pdf_path),
                "size_bytes": pdf_path.stat().st_size,
                "date_added": f"2026-09-{(idx % 28) + 1:02d}T00:00:00Z",
                "source_md5": f"md5-{idx:04d}",
            }
        )
    return candidates


def _make_stale_parents(count: int, *, version: int = 100) -> list[dict]:
    return [
        {
            "key": f"STALE{idx:04d}",
            "version": version,
            "data": {
                "key": f"STALE{idx:04d}",
                "version": version,
                "extra": (
                    f"Zotero Sync Web Cache source attachment: OLD{idx:04d}\n"
                    f"Zotero Sync Web Cache source MD5: old-md5-{idx:04d}"
                ),
            },
        }
        for idx in range(count)
    ]


class WebCacheBatchAndConcurrencyTests(unittest.TestCase):
    def test_resolve_web_cache_upload_workers_clamps_and_honors_env(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ZOTERO_WEB_CACHE_UPLOAD_WORKERS", None)
            with patch.object(zsync, "WEB_CACHE_UPLOAD_WORKERS", 4):
                self.assertEqual(zsync.resolve_web_cache_upload_workers(), 4)
                self.assertEqual(zsync.resolve_web_cache_upload_workers(0), 1)
                self.assertEqual(zsync.resolve_web_cache_upload_workers(99), 8)
            with patch.dict(os.environ, {"ZOTERO_WEB_CACHE_UPLOAD_WORKERS": "1"}):
                self.assertEqual(zsync.resolve_web_cache_upload_workers(), 1)
            with patch.dict(os.environ, {"ZOTERO_WEB_CACHE_UPLOAD_WORKERS": "16"}):
                self.assertEqual(zsync.resolve_web_cache_upload_workers(), 8)
            with patch.dict(os.environ, {"ZOTERO_WEB_CACHE_UPLOAD_WORKERS": "0"}):
                self.assertEqual(zsync.resolve_web_cache_upload_workers(), 1)

    def test_delete_batching_chunks_50_and_tracks_library_version(self):
        stale = _make_stale_parents(100, version=50)
        state = _CountingFakeZotero(cached_parents=stale, initial_version=50)
        client = state.make_client()

        removed, errors, final_version = zsync.delete_web_cache_parents_batch(
            client, stale, last_modified=50
        )

        self.assertEqual(removed, 100)
        self.assertEqual(errors, 0)
        self.assertEqual(final_version, 52)
        self.assertEqual(len(state.delete_calls), 2)
        self.assertEqual([call["count"] for call in state.delete_calls], [50, 50])
        self.assertEqual([call["last_modified"] for call in state.delete_calls], [50, 51])

    def test_delete_batch_conflict_falls_back_to_single_item_deletion(self):
        stale = _make_stale_parents(5, version=20)
        state = _CountingFakeZotero(
            cached_parents=stale,
            initial_version=20,
            fail_batch_delete_once=True,
            fail_single_delete_keys={"STALE0002"},
        )
        client = state.make_client()

        removed, errors, _ = zsync.delete_web_cache_parents_batch(
            client, stale, last_modified=20
        )

        self.assertEqual(removed, 4)
        self.assertEqual(errors, 1)
        # 1 failed batch call + 5 single-item fallback calls
        self.assertEqual(len(state.delete_calls), 6)
        self.assertTrue(state.delete_calls[0]["is_batch"])
        self.assertTrue(all(not call["is_batch"] for call in state.delete_calls[1:]))
        self.assertNotIn("STALE0002", state.deleted_keys)

    def test_delete_single_item_succeeds_and_refreshes_library_version(self):
        stale = _make_stale_parents(1, version=20)
        state = _CountingFakeZotero(cached_parents=stale, initial_version=20)
        client = state.make_client()

        removed, errors, final_version = zsync.delete_web_cache_parents_batch(
            client, stale, last_modified=20
        )

        self.assertEqual(removed, 1)
        self.assertEqual(errors, 0)
        self.assertEqual(final_version, 21)
        self.assertEqual(len(state.delete_calls), 1)
        self.assertFalse(state.delete_calls[0]["is_batch"])
        self.assertEqual(state.deleted_keys, ["STALE0000"])

    def test_delete_single_item_preserves_library_version_when_response_has_none(self):
        stale = _make_stale_parents(1, version=20)
        state = _CountingFakeZotero(cached_parents=stale, initial_version=20)
        client = state.make_client()

        with patch.object(zsync, "_extract_last_modified_version", return_value=None):
            removed, errors, final_version = zsync.delete_web_cache_parents_batch(
                client, stale, last_modified=20
            )

        self.assertEqual(removed, 1)
        self.assertEqual(errors, 0)
        self.assertEqual(final_version, 20)
        self.assertEqual(state.deleted_keys, ["STALE0000"])

    def test_delete_single_item_failure_logs_custom_prefix_and_handles_non_dict_parent(self):
        stale = _make_stale_parents(1, version=20)
        state = _CountingFakeZotero(
            cached_parents=stale,
            initial_version=20,
            fail_single_delete_keys={"STALE0000"},
        )
        client = state.make_client()

        with self.assertLogs(level="ERROR") as logs:
            removed, errors, final_version = zsync.delete_web_cache_parents_batch(
                client,
                stale,
                last_modified=20,
                log_prefix="Falha ao limpar pai incompleto",
            )

        self.assertEqual(removed, 0)
        self.assertEqual(errors, 1)
        self.assertEqual(final_version, 20)
        self.assertEqual(state.deleted_keys, [])
        self.assertTrue(
            any(
                "[WEB-CACHE] Falha ao limpar pai incompleto key=STALE0000: "
                "Simulated single delete failure for STALE0000" in msg
                for msg in logs.output
            )
        )

        class _FailingNonDictClient:
            def delete_item(self, payload):
                raise RuntimeError("non-dict boom")

        with self.assertLogs(level="ERROR") as non_dict_logs:
            removed, errors, final_version = zsync.delete_web_cache_parents_batch(
                _FailingNonDictClient(),
                ["RAW_KEY_123"],
                last_modified=20,
                log_prefix="Falha ao limpar pai incompleto",
            )

        self.assertEqual(removed, 0)
        self.assertEqual(errors, 1)
        self.assertEqual(final_version, 20)
        self.assertTrue(
            any(
                "[WEB-CACHE] Falha ao limpar pai incompleto key=RAW_KEY_123: non-dict boom"
                in msg
                for msg in non_dict_logs.output
            )
        )

    def test_create_batching_chunks_50_passes_timeout_and_records_partial_failures(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            candidates = _make_candidates(100, Path(temp_dir))
            state = _CountingFakeZotero(fail_create_indices={3, 57})
            client = state.make_client()

            created, errors = zsync.create_web_cache_parents_batch(client, candidates)

        self.assertEqual(len(state.create_calls), 2)
        self.assertEqual([call["count"] for call in state.create_calls], [50, 50])
        self.assertTrue(
            all(call["timeout"] == zsync.WEB_CACHE_CREATE_ITEMS_TIMEOUT_SECONDS for call in state.create_calls)
        )
        self.assertEqual(len(created), 98)
        self.assertEqual(errors, 2)
        created_src_keys = {cand["source_attachment_key"] for cand, _, _ in created}
        self.assertNotIn("SRC0003", created_src_keys)
        self.assertNotIn("SRC0057", created_src_keys)

    def test_reconcile_100_pdf_rotation_batches_metadata_writes_and_overlaps_uploads(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            candidates = _make_candidates(100, temp_path)
            stale_parents = _make_stale_parents(100, version=200)

            def _run_rotation(workers: int, upload_delay: float) -> tuple[dict, _CountingFakeZotero, float, set[int]]:
                state = _CountingFakeZotero(cached_parents=stale_parents, initial_version=200)
                upload_clients_lock = threading.Lock()
                upload_client_ids: set[int] = set()
                active_uploads = 0
                max_concurrent_uploads = 0

                def _fake_upload(worker_zot, local_path, parent_key):
                    nonlocal active_uploads, max_concurrent_uploads
                    with upload_clients_lock:
                        upload_client_ids.add(id(worker_zot))
                        active_uploads += 1
                        max_concurrent_uploads = max(max_concurrent_uploads, active_uploads)
                    if upload_delay > 0:
                        time.sleep(upload_delay)
                    with upload_clients_lock:
                        active_uploads -= 1
                    return {"success": [{"key": parent_key}]}

                stats = {}
                started = time.monotonic()
                with (
                    patch.object(zsync, "web_cache_enabled", return_value=True),
                    patch.object(zsync, "WEB_CACHE_GROUP_ID", "99999"),
                    patch.object(zsync, "API_KEY", "secret-key"),
                    patch.object(zsync, "WEB_CACHE_BUDGET_BYTES", 270 * 1024 * 1024),
                    patch.object(zsync, "build_web_cache_candidates", return_value=candidates),
                    patch.object(zsync.zotero, "Zotero", side_effect=state.make_client),
                    patch.object(zsync, "upload_web_cache_attachment", side_effect=_fake_upload),
                    patch.dict(os.environ, {"ZOTERO_WEB_CACHE_UPLOAD_WORKERS": str(workers)}),
                ):
                    zsync.reconcile_zotero_web_cache([], {}, stats)
                elapsed = time.monotonic() - started
                return stats, state, elapsed, upload_client_ids

            stats_seq, state_seq, elapsed_seq, clients_seq = _run_rotation(workers=1, upload_delay=0.004)
            stats_par, state_par, elapsed_par, clients_par = _run_rotation(workers=4, upload_delay=0.004)

            for stats, state in ((stats_seq, state_seq), (stats_par, state_par)):
                self.assertEqual(stats["web_cache_selected"], 100)
                self.assertEqual(stats["web_cache_removed"], 100)
                self.assertEqual(stats["web_cache_uploaded"], 100)
                self.assertEqual(stats["web_cache_errors"], 0)
                # 2 delete batches (50+50) + 2 create batches (50+50) = 4 metadata writes
                self.assertEqual(len(state.delete_calls), 2)
                self.assertEqual(len(state.create_calls), 2)
                self.assertEqual(len(state.delete_calls) + len(state.create_calls), 4)

            # workers=1 uses the single main client; workers=4 uses dedicated worker clients
            self.assertEqual(len(clients_seq), 1)
            self.assertGreaterEqual(len(clients_par), 2)
            self.assertLessEqual(len(clients_par), 4)
            self.assertTrue(all(client.closed for client in state_par.client_instances[1:]))
            # Concurrent uploads with 4 workers should complete significantly faster than serial
            self.assertLess(elapsed_par, elapsed_seq * 0.65)

    def test_concurrent_upload_error_isolation_and_batched_parent_cleanup(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            candidates = _make_candidates(12, Path(temp_dir))
            state = _CountingFakeZotero(
                cached_parents=[],
                initial_version=10,
                return_successful_items=False,
            )
            client_by_thread: dict[int, int] = {}
            lock = threading.Lock()

            def _fake_upload(worker_zot, local_path, parent_key):
                tid = threading.get_ident()
                with lock:
                    if tid in client_by_thread:
                        assert client_by_thread[tid] == id(worker_zot)
                    else:
                        client_by_thread[tid] = id(worker_zot)
                if parent_key == "CREATED0002":
                    raise RuntimeError("upload timeout")
                if parent_key == "CREATED0007":
                    return {"failure": [{"message": "storage error"}]}
                return {"success": [{}]}

            stats = {}
            with (
                patch.object(zsync, "web_cache_enabled", return_value=True),
                patch.object(zsync, "WEB_CACHE_GROUP_ID", "99999"),
                patch.object(zsync, "API_KEY", "secret-key"),
                patch.object(zsync, "WEB_CACHE_BUDGET_BYTES", 270 * 1024 * 1024),
                patch.object(zsync, "build_web_cache_candidates", return_value=candidates),
                patch.object(zsync.zotero, "Zotero", side_effect=state.make_client),
                patch.object(zsync, "upload_web_cache_attachment", side_effect=_fake_upload),
                patch.dict(os.environ, {"ZOTERO_WEB_CACHE_UPLOAD_WORKERS": "4"}),
            ):
                zsync.reconcile_zotero_web_cache([], {}, stats)

            # Each worker thread used its own distinct client instance
            self.assertEqual(len(set(client_by_thread.values())), len(client_by_thread))
            self.assertEqual(stats["web_cache_selected"], 12)
            self.assertEqual(stats["web_cache_uploaded"], 10)
            self.assertEqual(stats["web_cache_errors"], 2)
            # Cleanup of failed parents must not inflate web_cache_removed
            self.assertEqual(stats["web_cache_removed"], 0)
            # Both failed parents were fetched and deleted in a single batch call
            self.assertEqual(set(state.item_calls), {"CREATED0002", "CREATED0007"})
            self.assertEqual(len(state.delete_calls), 1)
            self.assertTrue(state.delete_calls[0]["is_batch"])
            self.assertEqual(set(state.deleted_keys), {"CREATED0002", "CREATED0007"})

    def test_shared_backoff_gate_pauses_all_workers(self):
        now = [100.0]
        sleeps: list[float] = []

        def fake_clock() -> float:
            return now[0]

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            now[0] += seconds

        gate = zsync.WebCacheBackoffGate(clock=fake_clock, sleep_fn=fake_sleep)
        worker_a = types.SimpleNamespace(_set_backoff=lambda d: None, _check_backoff=lambda: None)
        worker_b = types.SimpleNamespace(_set_backoff=lambda d: None, _check_backoff=lambda: None)
        gate.attach(worker_a)
        gate.attach(worker_b)

        # Worker A observes a 3-second server backoff (e.g. HTTP 429 Retry-After: 3)
        worker_a._set_backoff("3")
        # Worker B immediately checks backoff before its next request and must sleep 3s
        worker_b._check_backoff()
        self.assertEqual(sleeps, [3.0])
        # Once backoff window has elapsed, subsequent checks do not sleep
        worker_a._check_backoff()
        self.assertEqual(sleeps, [3.0])


class LazyWebCacheCandidateResolutionTests(unittest.TestCase):
    @staticmethod
    def _make_imported_pdf(
        storage_dir: Path,
        key: str,
        *,
        date_added: str,
        size_bytes: int | None,
        filename: str = "paper.pdf",
        parent_key: str = "",
        raw_path: str | None = None,
    ) -> dict:
        if size_bytes is not None:
            key_dir = storage_dir / key
            key_dir.mkdir(exist_ok=True)
            pdf_path = key_dir / filename
            with open(pdf_path, "wb") as fh:
                fh.truncate(size_bytes)
        data = {
            "key": key,
            "itemType": "attachment",
            "contentType": "application/pdf",
            "linkMode": "imported_file",
            "filename": filename,
            "dateAdded": date_added,
        }
        if parent_key:
            data["parentItem"] = parent_key
        if raw_path is not None:
            data["path"] = raw_path
        return {"key": key, "data": data}

    def test_budget_none_preserves_full_scan_order_and_zero_byte_items(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            target_dir = Path(temp_dir) / "target"
            storage_dir.mkdir()
            target_dir.mkdir()

            attachments = [
                self._make_imported_pdf(
                    storage_dir, "OLD00001", date_added="2026-01-01T00:00:00Z", size_bytes=100
                ),
                self._make_imported_pdf(
                    storage_dir, "ZERO0002", date_added="2026-01-03T00:00:00Z", size_bytes=0
                ),
                self._make_imported_pdf(
                    storage_dir, "MISS0003", date_added="2026-01-04T00:00:00Z", size_bytes=None
                ),
                self._make_imported_pdf(
                    storage_dir, "NEW00004", date_added="2026-01-02T00:00:00Z", size_bytes=200
                ),
            ]
            stats = {}
            with (
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                patch.object(zsync, "TARGET_FOLDER", str(target_dir)),
            ):
                candidates = zsync.build_web_cache_candidates(
                    attachments, {}, budget_bytes=None, stats=stats
                )

        self.assertEqual(
            [c["source_attachment_key"] for c in candidates],
            ["OLD00001", "ZERO0002", "NEW00004"],
        )
        self.assertEqual([c["size_bytes"] for c in candidates], [100, 0, 200])
        self.assertEqual(stats["web_cache_skipped_unavailable"], 1)

    def test_non_positive_budget_returns_empty_with_zero_disk_calls(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            storage_dir.mkdir()
            attachments = [
                self._make_imported_pdf(
                    storage_dir, "PDF00001", date_added="2026-01-01T00:00:00Z", size_bytes=100
                )
            ]
            with (
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                patch.object(os, "scandir", side_effect=AssertionError("should not touch disk")),
            ):
                self.assertEqual(
                    zsync.build_web_cache_candidates(attachments, {}, budget_bytes=0),
                    [],
                )
                self.assertEqual(
                    zsync.build_web_cache_candidates(attachments, {}, budget_bytes=-10),
                    [],
                )

    def test_zero_slack_matches_select_recent_on_ties_duplicates_zero_and_oversized(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            target_dir = Path(temp_dir) / "target"
            storage_dir.mkdir()
            target_dir.mkdir()

            parents = {
                "PAR0001": {"key": "PAR0001", "data": {"dateAdded": "2026-05-05T00:00:00Z"}},
            }
            # Includes duplicate key with identical date_added (Timsort stability check),
            # date_added tie broken by key, zero-byte file, oversized file, unavailable file,
            # and parent dateAdded fallback.
            attachments = [
                self._make_imported_pdf(
                    storage_dir, "DUPKEY01", date_added="2026-05-10T00:00:00Z", size_bytes=40, filename="a.pdf", raw_path="storage:a.pdf"
                ),
                self._make_imported_pdf(
                    storage_dir, "DUPKEY01", date_added="2026-05-10T00:00:00Z", size_bytes=30, filename="b.pdf", raw_path="storage:b.pdf"
                ),
                self._make_imported_pdf(
                    storage_dir, "ZERO0001", date_added="2026-05-12T00:00:00Z", size_bytes=0
                ),
                self._make_imported_pdf(
                    storage_dir, "OVER0001", date_added="2026-05-11T00:00:00Z", size_bytes=500
                ),
                self._make_imported_pdf(
                    storage_dir, "MISS0001", date_added="2026-05-11T00:00:00Z", size_bytes=None
                ),
                self._make_imported_pdf(
                    storage_dir, "TIEB0001", date_added="2026-05-08T00:00:00Z", size_bytes=20
                ),
                self._make_imported_pdf(
                    storage_dir, "TIEA0001", date_added="2026-05-08T00:00:00Z", size_bytes=25
                ),
                self._make_imported_pdf(
                    storage_dir, "PARFALL1", date_added="", size_bytes=10, parent_key="PAR0001"
                ),
                self._make_imported_pdf(
                    storage_dir, "OLDER001", date_added="2026-05-01T00:00:00Z", size_bytes=5
                ),
            ]
            # Budget = 40 + 30 + 20 + 10 = 100 (TIEA0001=25 doesn't fit in remaining 10, PARFALL1=10 fills exact 100)
            budget = 100
            with (
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                patch.object(zsync, "TARGET_FOLDER", str(target_dir)),
            ):
                full_candidates = zsync.build_web_cache_candidates(
                    attachments, parents, budget_bytes=None
                )
                expected, expected_bytes = zsync.select_recent_web_cache_candidates(
                    full_candidates, budget
                )
                lazy_candidates = zsync.build_web_cache_candidates(
                    attachments, parents, budget_bytes=budget, budget_slack_bytes=0
                )

        self.assertEqual(
            [(c["source_attachment_key"], c["size_bytes"], c["local_path"]) for c in lazy_candidates],
            [(c["source_attachment_key"], c["size_bytes"], c["local_path"]) for c in expected],
        )
        self.assertEqual(sum(c["size_bytes"] for c in lazy_candidates), expected_bytes)
        self.assertEqual(expected_bytes, budget)

    def test_budget_slack_stops_early_and_tracks_only_inspected_unavailable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            target_dir = Path(temp_dir) / "target"
            storage_dir.mkdir()
            target_dir.mkdir()

            mib = 1024 * 1024
            attachments = [
                # Inspected unavailable (newest)
                self._make_imported_pdf(
                    storage_dir, "MISSNEW1", date_added="2026-06-10T00:00:00Z", size_bytes=None
                ),
                # Fills 9.5 MiB of 10 MiB budget -> remaining 0.5 MiB <= 1 MiB slack -> stop!
                self._make_imported_pdf(
                    storage_dir, "BIGPDF01", date_added="2026-06-09T00:00:00Z", size_bytes=9 * mib + mib // 2
                ),
                # Older tiny PDF that would fit if slack were 0, plus older unavailable PDF
                self._make_imported_pdf(
                    storage_dir, "TINYOLD1", date_added="2026-06-02T00:00:00Z", size_bytes=128 * 1024
                ),
                self._make_imported_pdf(
                    storage_dir, "MISSOLD1", date_added="2026-06-01T00:00:00Z", size_bytes=None
                ),
            ]
            stats = {}
            with (
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                patch.object(zsync, "TARGET_FOLDER", str(target_dir)),
            ):
                candidates = zsync.build_web_cache_candidates(
                    attachments,
                    {},
                    budget_bytes=10 * mib,
                    budget_slack_bytes=zsync.WEB_CACHE_BUDGET_SLACK_BYTES,
                    stats=stats,
                )

        self.assertEqual([c["source_attachment_key"] for c in candidates], ["BIGPDF01"])
        # Only MISSNEW1 was inspected; MISSOLD1 was never touched.
        self.assertEqual(stats["web_cache_skipped_unavailable"], 1)

    def test_lazy_resolution_uses_ok_filesystem_calls_on_large_library(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage_dir = Path(temp_dir) / "storage"
            target_dir = Path(temp_dir) / "target"
            storage_dir.mkdir()
            target_dir.mkdir()

            rng = random.Random(20261220)
            total_pdfs = 1_200
            attachments = []
            for index in range(total_pdfs):
                key = f"LIB{index:05d}"
                size_bytes = rng.randint(512 * 1024, 10 * 1024 * 1024)
                day = (index % 28) + 1
                month = ((index // 28) % 12) + 1
                year = 2021 + (index // (28 * 12))
                attachments.append(
                    self._make_imported_pdf(
                        storage_dir,
                        key,
                        date_added=f"{year:04d}-{month:02d}-{day:02d}T{index % 24:02d}:00:00Z",
                        size_bytes=size_bytes,
                        filename=f"doc-{index:05d}.pdf",
                    )
                )
            rng.shuffle(attachments)

            scandir_calls = 0
            lstat_calls = 0
            resolve_calls = 0
            real_scandir = os.scandir
            real_lstat = os.lstat
            real_resolve = Path.resolve

            def counting_scandir(path="."):
                nonlocal scandir_calls
                scandir_calls += 1
                return real_scandir(path)

            def counting_lstat(path, *args, **kwargs):
                nonlocal lstat_calls
                lstat_calls += 1
                return real_lstat(path, *args, **kwargs)

            def counting_resolve(self, strict=False):
                nonlocal resolve_calls
                resolve_calls += 1
                return real_resolve(self, strict=strict)

            with (
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                patch.object(zsync, "TARGET_FOLDER", str(target_dir)),
                patch.object(os, "scandir", side_effect=counting_scandir),
                patch.object(os, "lstat", side_effect=counting_lstat),
                patch.object(Path, "resolve", autospec=True, side_effect=counting_resolve),
            ):
                candidates = zsync.build_web_cache_candidates(
                    attachments,
                    {},
                    budget_bytes=zsync.WEB_CACHE_BUDGET_BYTES,
                )

            selected, selected_bytes = zsync.select_recent_web_cache_candidates(
                candidates,
                zsync.WEB_CACHE_BUDGET_BYTES,
            )

        self.assertGreater(len(candidates), 30)
        self.assertEqual(len(selected), len(candidates))
        self.assertLessEqual(selected_bytes, zsync.WEB_CACHE_BUDGET_BYTES)
        self.assertGreaterEqual(
            selected_bytes,
            zsync.WEB_CACHE_BUDGET_BYTES - zsync.WEB_CACHE_BUDGET_SLACK_BYTES,
        )
        # O(K) guardrails: must not revert to O(N=1,200) scanning or per-item Path.resolve()
        self.assertLess(scandir_calls, 150)
        self.assertLess(lstat_calls, 150)
        self.assertLessEqual(resolve_calls, 2)


class LastModifiedVersionHeaderParsingTests(unittest.TestCase):
    @staticmethod
    def _make_client(headers):
        return types.SimpleNamespace(request=types.SimpleNamespace(headers=headers))

    def test_parses_header_casing_variants_and_int_or_str_values(self):
        cases = [
            ({"Last-Modified-Version": "42"}, 42),
            ({"last-modified-version": "108"}, 108),
            ({"LAST-MODIFIED-VERSION": "7"}, 7),
            ({"LaSt-MoDiFiEd-VeRsIoN": " 99 "}, 99),
            ({"Last-Modified-Version": 123}, 123),
            ({"last-modified-version": 0}, 0),
        ]
        for headers, expected in cases:
            with self.subTest(headers=headers):
                self.assertEqual(
                    zsync._extract_last_modified_version(self._make_client(headers)),
                    expected,
                )

    def test_rejects_bool_float_and_invalid_values(self):
        invalid_values = [True, False, 42.0, 42.9, "42.5", "not-a-number", "", None, ["42"], {"v": 42}]
        for value in invalid_values:
            with self.subTest(value=value):
                client = self._make_client({"Last-Modified-Version": value})
                self.assertIsNone(zsync._extract_last_modified_version(client))

    def test_handles_missing_headers_and_non_string_header_keys(self):
        class _SpoofedKey:
            def __str__(self) -> str:
                return "Last-Modified-Version"

        self.assertIsNone(zsync._extract_last_modified_version(None))
        self.assertIsNone(zsync._extract_last_modified_version(types.SimpleNamespace()))
        self.assertIsNone(zsync._extract_last_modified_version(types.SimpleNamespace(request=None)))
        self.assertIsNone(zsync._extract_last_modified_version(self._make_client(None)))
        self.assertIsNone(zsync._extract_last_modified_version(self._make_client({})))
        self.assertIsNone(zsync._extract_last_modified_version(self._make_client(12345)))
        self.assertIsNone(
            zsync._extract_last_modified_version(self._make_client({_SpoofedKey(): "55", 1: "66"}))
        )
        self.assertEqual(
            zsync._extract_last_modified_version(
                self._make_client({1: "ignore", None: "ignore", "LAST-MODIFIED-VERSION": "77"})
            ),
            77,
        )

    def test_supports_duck_typed_header_containers(self):
        class _DuckHeaders:
            def __init__(self, pairs):
                self._pairs = list(pairs)

            def get(self, key, default=None):
                for k, v in self._pairs:
                    if k == key:
                        return v
                return default

            def items(self):
                return list(self._pairs)

        class _GetOnlyHeaders:
            def __init__(self, data):
                self._data = data

            def get(self, key, default=None):
                return self._data.get(key, default)

        self.assertEqual(
            zsync._extract_last_modified_version(
                self._make_client(_DuckHeaders([("Last-Modified-Version", "31")]))
            ),
            31,
        )
        self.assertEqual(
            zsync._extract_last_modified_version(
                self._make_client(_DuckHeaders([("LAST-MODIFIED-VERSION", 32)]))
            ),
            32,
        )
        self.assertIsNone(
            zsync._extract_last_modified_version(
                self._make_client(_DuckHeaders([("Last-Modified-Version", True)]))
            )
        )
        self.assertEqual(
            zsync._extract_last_modified_version(
                self._make_client(_GetOnlyHeaders({"last-modified-version": "33"}))
            ),
            33,
        )
        self.assertIsNone(
            zsync._extract_last_modified_version(
                self._make_client(_GetOnlyHeaders({"OTHER": "33"}))
            )
        )


class WorkerPoolHelperTests(unittest.TestCase):
    def test_resolve_clamped_workers_applies_explicit_env_default_and_bounds(self):
        env_var = "ZOTERO_TEST_CLAMPED_WORKERS"
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(env_var, None)
            self.assertEqual(zsync._resolve_clamped_workers(None, env_var, 4, 1, 8), 4)
            self.assertEqual(zsync._resolve_clamped_workers(0, env_var, 4, 1, 8), 1)
            self.assertEqual(zsync._resolve_clamped_workers(20, env_var, 4, 1, 8), 8)
            self.assertEqual(zsync._resolve_clamped_workers(3, env_var, 4, 1, 8), 3)
            with patch.dict(os.environ, {env_var: "6"}):
                self.assertEqual(zsync._resolve_clamped_workers(None, env_var, 4, 1, 8), 6)
                self.assertEqual(zsync._resolve_clamped_workers(2, env_var, 4, 1, 8), 2)
            with patch.dict(os.environ, {env_var: "   "}):
                self.assertEqual(zsync._resolve_clamped_workers(None, env_var, 4, 1, 8), 4)

    def test_run_with_zotero_worker_pool_empty_items_skips_factory(self):
        factory_calls = 0

        def _factory():
            nonlocal factory_calls
            factory_calls += 1
            return object()

        results = list(
            zsync._run_with_zotero_worker_pool(
                [],
                max_workers=4,
                client_factory=_factory,
                task_fn=lambda client, item: item,
            )
        )
        self.assertEqual(results, [])
        self.assertEqual(factory_calls, 0)

    def test_run_with_zotero_worker_pool_closes_all_clients_on_unhandled_exception(self):
        created_clients = []
        clients_lock = threading.Lock()

        class _FakeClient:
            def __init__(self) -> None:
                self.closed = False
                self.client = self

            def close(self) -> None:
                self.closed = True

        def _factory():
            client = _FakeClient()
            with clients_lock:
                created_clients.append(client)
            return client

        def _task(client, item):
            if item == 2:
                raise RuntimeError("boom in worker")
            return item * 10

        with self.assertRaisesRegex(RuntimeError, "boom in worker"):
            list(
                zsync._run_with_zotero_worker_pool(
                    [1, 2, 3, 4],
                    max_workers=3,
                    client_factory=_factory,
                    task_fn=_task,
                )
            )

        self.assertGreaterEqual(len(created_clients), 1)
        self.assertLessEqual(len(created_clients), 3)
        self.assertTrue(all(client.closed for client in created_clients))


if __name__ == "__main__":
    unittest.main()
