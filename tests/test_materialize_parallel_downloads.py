import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import bench_materialization_downloads as bench
import zotero_sync_webdav as zsync


class _FakeDownloadClient:
    """Test double simulating a Pyzotero client with dump(), backoff hooks, and close()."""

    def __init__(
        self,
        *,
        on_dump=None,
        backoff_gate: zsync.WebCacheBackoffGate | None = None,
    ) -> None:
        self._on_dump = on_dump
        self.closed = False
        self.client = self
        self.dump_calls: list[tuple[str, str | None, str | None]] = []
        if backoff_gate is not None:
            backoff_gate.attach(self)

    def _set_backoff(self, duration: str | float) -> None:
        return None

    def _check_backoff(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    def dump(self, key: str, filename: str | None = None, path: str | None = None) -> None:
        self.dump_calls.append((key, filename, path))
        if self._on_dump is not None:
            self._on_dump(self, key, filename, path)
            return
        assert filename is not None and path is not None
        (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())


def _make_attachment(key: str, filename: str, *, date_modified: str = "2026-12-01T12:00:00Z") -> dict:
    return {
        "key": key,
        "data": {
            "key": key,
            "itemType": "attachment",
            "contentType": "application/pdf",
            "filename": filename,
            "dateModified": date_modified,
        },
    }


def _empty_stats() -> dict:
    return {
        "downloaded_zotero": 0,
        "local_copies": 0,
        "materialized_drive": 0,
        "errors": 0,
        "mtime_ties": 0,
    }


class MaterializeParallelDownloadsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.target_folder = self.root / "drive"
        self.local_storage = self.root / "storage"
        self.target_folder.mkdir()
        self.local_storage.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolve_materialize_download_workers_defaults_clamps_and_honors_env(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS", None)
            with patch.object(zsync, "MATERIALIZE_DOWNLOAD_WORKERS", 4):
                self.assertEqual(zsync.resolve_materialize_download_workers(), 4)
                self.assertEqual(zsync.resolve_materialize_download_workers(0), 1)
                self.assertEqual(zsync.resolve_materialize_download_workers(-3), 1)
                self.assertEqual(zsync.resolve_materialize_download_workers(99), 8)
                self.assertEqual(zsync.resolve_materialize_download_workers(6), 6)
            with patch.dict(os.environ, {"ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS": "1"}):
                self.assertEqual(zsync.resolve_materialize_download_workers(), 1)
            with patch.dict(os.environ, {"ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS": "16"}):
                self.assertEqual(zsync.resolve_materialize_download_workers(), 8)
            with patch.dict(os.environ, {"ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS": "0"}):
                self.assertEqual(zsync.resolve_materialize_download_workers(), 1)

    def test_create_materialize_download_client_normalizes_plural_library_type(self):
        real_user_zot = zsync.zotero.Zotero("12345", "user", "secret-key", upload_timeout=45)
        self.assertEqual(real_user_zot.library_type, "users")
        gate = zsync.WebCacheBackoffGate()
        cloned_user = zsync._create_materialize_download_client(real_user_zot, gate)
        try:
            self.assertEqual(cloned_user.library_id, "12345")
            self.assertEqual(cloned_user.library_type, "users")
            self.assertEqual(cloned_user.api_key, "secret-key")
        finally:
            zsync._close_zotero_client(cloned_user)
            zsync._close_zotero_client(real_user_zot)

        real_group_zot = zsync.zotero.Zotero("67890", "group", "secret-key", upload_timeout=45)
        self.assertEqual(real_group_zot.library_type, "groups")
        cloned_group = zsync._create_materialize_download_client(real_group_zot, gate)
        try:
            self.assertEqual(cloned_group.library_id, "67890")
            self.assertEqual(cloned_group.library_type, "groups")
        finally:
            zsync._close_zotero_client(cloned_group)
            zsync._close_zotero_client(real_group_zot)

    def test_bounded_concurrency_reaches_and_respects_worker_limit(self):
        attachments = [_make_attachment(f"CONC{i:04d}", f"doc-{i:02d}.pdf") for i in range(16)]
        lock = threading.Lock()
        in_flight = 0
        peak_in_flight = 0
        barrier = threading.Barrier(4, timeout=5.0)
        client_by_thread: dict[int, int] = {}
        worker_clients: list[_FakeDownloadClient] = []

        def _on_dump(client, key, filename, path):
            nonlocal in_flight, peak_in_flight
            tid = threading.get_ident()
            with lock:
                if tid in client_by_thread:
                    self.assertEqual(client_by_thread[tid], id(client))
                else:
                    client_by_thread[tid] = id(client)
                in_flight += 1
                peak_in_flight = max(peak_in_flight, in_flight)
            try:
                # First wave of 4 workers synchronizes at the barrier; fails if serial!
                try:
                    barrier.wait()
                except threading.BrokenBarrierError:
                    pass
                time.sleep(0.02)
                (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())
            finally:
                with lock:
                    in_flight -= 1

        def _factory(gate):
            client = _FakeDownloadClient(on_dump=_on_dump, backoff_gate=gate)
            with lock:
                worker_clients.append(client)
            return client

        main_zot = _FakeDownloadClient()
        stats = _empty_stats()

        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                main_zot,
                attachments,
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats,
                [],
                download_workers=4,
                worker_client_factory=_factory,
            )

        self.assertEqual(peak_in_flight, 4)
        self.assertLessEqual(peak_in_flight, 4)
        self.assertEqual(len(worker_clients), 4)
        self.assertEqual(len(set(client_by_thread.values())), len(client_by_thread))
        self.assertTrue(all(client.closed for client in worker_clients))
        self.assertEqual(main_zot.dump_calls, [])
        self.assertEqual(stats["downloaded_zotero"], 16)
        self.assertEqual(stats["local_copies"], 16)
        self.assertEqual(stats["materialized_drive"], 16)
        self.assertEqual(stats["errors"], 0)

    def test_shared_backoff_gate_pauses_sibling_workers_before_dump(self):
        attachments = [_make_attachment(f"BKOF{i:04d}", f"bk-{i:02d}.pdf") for i in range(6)]
        gate = zsync.WebCacheBackoffGate()
        lock = threading.Lock()
        backoff_triggered_at: list[float] = []
        second_wave_started_at: list[float] = []
        first_wave_barrier = threading.Barrier(2, timeout=5.0)
        call_count = 0

        def _on_dump(client, key, filename, path):
            nonlocal call_count
            with lock:
                call_count += 1
                my_index = call_count
            if my_index <= 2:
                first_wave_barrier.wait()
                if my_index == 1:
                    # Worker 1 observes HTTP 429 / Backoff: 0.15s
                    backoff_triggered_at.append(time.monotonic())
                    client._set_backoff("0.15")
            else:
                # Subsequent dumps across sibling workers must not start before backoff expires
                with lock:
                    second_wave_started_at.append(time.monotonic())
            (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())

        worker_clients: list[_FakeDownloadClient] = []

        def _factory(shared_gate):
            self.assertIs(shared_gate, gate)
            client = _FakeDownloadClient(on_dump=_on_dump, backoff_gate=shared_gate)
            with lock:
                worker_clients.append(client)
            return client

        stats = _empty_stats()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                _FakeDownloadClient(),
                attachments,
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats,
                [],
                download_workers=2,
                worker_client_factory=_factory,
                backoff_gate=gate,
            )

        self.assertEqual(len(backoff_triggered_at), 1)
        self.assertGreaterEqual(len(second_wave_started_at), 4)
        trigger_ts = backoff_triggered_at[0]
        # Every sibling worker call after the trigger must wait until the backoff window elapses
        self.assertTrue(
            all(ts - trigger_ts >= 0.13 for ts in second_wave_started_at),
            f"Expected sibling workers to pause >= 0.13s, got deltas={[ts - trigger_ts for ts in second_wave_started_at]}",
        )
        self.assertTrue(all(client.closed for client in worker_clients))
        self.assertEqual(stats["materialized_drive"], 6)
        self.assertEqual(stats["errors"], 0)

    def test_worker_clients_close_on_exception_and_errors_do_not_abort_batch(self):
        attachments = [_make_attachment(f"ERRK{i:04d}", f"err-{i:02d}.pdf") for i in range(8)]
        failing_keys = {"ERRK0002", "ERRK0005"}
        lock = threading.Lock()
        worker_clients: list[_FakeDownloadClient] = []

        def _on_dump(client, key, filename, path):
            if key in failing_keys:
                raise RuntimeError(f"simulated dump failure for {key}")
            (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())

        def _factory(gate):
            client = _FakeDownloadClient(on_dump=_on_dump, backoff_gate=gate)
            with lock:
                worker_clients.append(client)
            return client

        stats = _empty_stats()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                _FakeDownloadClient(),
                attachments,
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats,
                [],
                download_workers=4,
                worker_client_factory=_factory,
            )

        self.assertGreaterEqual(len(worker_clients), 1)
        self.assertTrue(all(client.closed for client in worker_clients))
        self.assertEqual(stats["downloaded_zotero"], 6)
        self.assertEqual(stats["local_copies"], 6)
        self.assertEqual(stats["materialized_drive"], 6)
        self.assertEqual(stats["errors"], 2)

    def test_compute_sha256_and_set_cached_hash_run_only_on_main_thread(self):
        attachments = [_make_attachment(f"MAIN{i:04d}", f"main-{i:02d}.pdf") for i in range(8)]
        main_tid = threading.main_thread().ident
        hash_tids: list[int] = []
        cache_tids: list[int] = []
        real_compute_sha256 = zsync.compute_sha256
        real_set_cached_hash = zsync.set_cached_hash

        def _spy_compute_sha256(*args, **kwargs):
            hash_tids.append(threading.get_ident())
            return real_compute_sha256(*args, **kwargs)

        def _spy_set_cached_hash(*args, **kwargs):
            cache_tids.append(threading.get_ident())
            return real_set_cached_hash(*args, **kwargs)

        stats = _empty_stats()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
            patch.object(zsync, "compute_sha256", side_effect=_spy_compute_sha256),
            patch.object(zsync, "set_cached_hash", side_effect=_spy_set_cached_hash),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                _FakeDownloadClient(),
                attachments,
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats,
                [],
                download_workers=4,
                worker_client_factory=lambda gate: _FakeDownloadClient(backoff_gate=gate),
            )

        self.assertEqual(stats["materialized_drive"], 8)
        self.assertGreaterEqual(len(hash_tids), 8)
        self.assertGreaterEqual(len(cache_tids), 8)
        self.assertTrue(all(tid == main_tid for tid in hash_tids))
        self.assertTrue(all(tid == main_tid for tid in cache_tids))

    def test_deduplicates_planned_downloads_by_target_path_and_falls_back_on_first_failure(self):
        # Two distinct keys targeting the exact same normalized Drive path, plus two other keys
        attachments = [
            _make_attachment("DUPA0001", "Shared Paper.pdf"),
            _make_attachment("DUPB0002", "shared paper.pdf"),
            _make_attachment("OTHR0003", "Other 1.pdf"),
            _make_attachment("OTHR0004", "Other 2.pdf"),
        ]

        # Case 1: First key succeeds -> second key must not trigger any download
        worker_keys: list[str] = []
        main_keys: list[str] = []
        lock = threading.Lock()

        def _worker_dump_ok(client, key, filename, path):
            with lock:
                worker_keys.append(key)
            (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())

        def _main_dump_record(client, key, filename, path):
            main_keys.append(key)
            (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())

        stats_ok = _empty_stats()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                _FakeDownloadClient(on_dump=_main_dump_record),
                attachments,
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats_ok,
                [],
                download_workers=4,
                worker_client_factory=lambda gate: _FakeDownloadClient(
                    on_dump=_worker_dump_ok, backoff_gate=gate
                ),
            )

        self.assertEqual(set(worker_keys), {"DUPA0001", "OTHR0003", "OTHR0004"})
        self.assertNotIn("DUPB0002", worker_keys)
        self.assertEqual(main_keys, [])
        self.assertEqual(stats_ok["downloaded_zotero"], 3)
        self.assertEqual(stats_ok["materialized_drive"], 3)
        self.assertEqual(stats_ok["errors"], 0)

        # Case 2: First key fails in Phase 1 -> Phase 2 falls back to second key on main thread
        with tempfile.TemporaryDirectory() as tmp2:
            drive2 = Path(tmp2) / "drive"
            storage2 = Path(tmp2) / "storage"
            drive2.mkdir()
            storage2.mkdir()
            worker_keys_2: list[str] = []
            main_keys_2: list[str] = []

            def _worker_dump_first_fails(client, key, filename, path):
                with lock:
                    worker_keys_2.append(key)
                if key == "DUPA0001":
                    raise RuntimeError("first key unavailable")
                (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())

            def _main_dump_fallback(client, key, filename, path):
                main_keys_2.append(key)
                (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n".encode())

            stats_fb = _empty_stats()
            with (
                patch.object(zsync, "TARGET_FOLDER", str(drive2)),
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage2)),
                patch.object(zsync, "HASH_CACHE", {}),
            ):
                zsync.materialize_zotero_attachments_to_drive(
                    _FakeDownloadClient(on_dump=_main_dump_fallback),
                    attachments,
                    {},
                    {},
                    {},
                    {},
                    {},
                    {},
                    {},
                    {},
                    stats_fb,
                    [],
                    download_workers=4,
                    worker_client_factory=lambda gate: _FakeDownloadClient(
                        on_dump=_worker_dump_first_fails, backoff_gate=gate
                    ),
                )

            self.assertEqual(set(worker_keys_2), {"DUPA0001", "OTHR0003", "OTHR0004"})
            # DUPB0002 was deduplicated in Phase 1 and fell back on main thread in Phase 2
            self.assertEqual(main_keys_2, ["DUPB0002"])
            self.assertEqual(stats_fb["downloaded_zotero"], 3)
            self.assertEqual(stats_fb["materialized_drive"], 3)
            self.assertEqual(stats_fb["errors"], 1)

    def test_phase2_live_drive_path_index_updates_skip_duplicate_target_paths(self):
        first_pdf = self.local_storage / "LIVE0001" / "Shared Paper.pdf"
        second_pdf = self.local_storage / "LIVE0002" / "shared paper.pdf"
        first_pdf.parent.mkdir(parents=True)
        second_pdf.parent.mkdir(parents=True)
        first_pdf.write_bytes(b"%PDF-1.4 first content\n")
        second_pdf.write_bytes(b"%PDF-1.4 second different content\n")

        attachments = [
            _make_attachment("LIVE0001", "Shared Paper.pdf"),
            _make_attachment("LIVE0002", "shared paper.pdf"),
        ]
        drive_path_index: dict[str, str] = {}
        drive_path_aggressive_index: dict[str, str] = {}
        hashed_paths: list[str] = []
        real_compute_sha256 = zsync.compute_sha256

        def _spy_compute_sha256(path, *args, **kwargs):
            hashed_paths.append(str(path))
            return real_compute_sha256(path, *args, **kwargs)

        main_zot = _FakeDownloadClient()
        stats = _empty_stats()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
            patch.object(zsync, "compute_sha256", side_effect=_spy_compute_sha256),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                main_zot,
                attachments,
                {},
                {},
                {},
                {},
                drive_path_index,
                drive_path_aggressive_index,
                {},
                {"LIVE0001": str(first_pdf), "LIVE0002": str(second_pdf)},
                stats,
                [],
                download_workers=1,
            )

        expected_dest = self.target_folder / "Shared Paper.pdf"
        self.assertTrue(expected_dest.exists())
        self.assertEqual(expected_dest.read_bytes(), b"%PDF-1.4 first content\n")
        self.assertEqual(stats["materialized_drive"], 1)
        self.assertEqual(stats["errors"], 0)
        self.assertEqual(main_zot.dump_calls, [])
        # Second attachment was skipped by the live drive_path_index update before hashing
        self.assertEqual(hashed_paths, [str(first_pdf)])
        self.assertIn(zsync.normalize_relative_path_key("Shared Paper.pdf"), drive_path_index)
        self.assertIn(
            zsync.normalize_relative_path_aggressive_key("Shared Paper.pdf"),
            drive_path_aggressive_index,
        )

    def test_serial_fallback_for_single_file_workers_one_and_mock_client(self):
        factory_calls = 0

        def _counting_factory(gate):
            nonlocal factory_calls
            factory_calls += 1
            return _FakeDownloadClient(backoff_gate=gate)

        # 1. Single missing PDF -> skips thread pool
        single_zot = _FakeDownloadClient()
        stats1 = _empty_stats()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                single_zot,
                [_make_attachment("ONE00001", "single.pdf")],
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats1,
                [],
                download_workers=4,
                worker_client_factory=_counting_factory,
            )
        self.assertEqual(factory_calls, 0)
        self.assertEqual(len(single_zot.dump_calls), 1)
        self.assertEqual(stats1["materialized_drive"], 1)

        # 2. Non-zotero.Zotero mock client without worker_client_factory -> safe serial fallback
        mock_zot = _FakeDownloadClient()
        stats2 = _empty_stats()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                mock_zot,
                [
                    _make_attachment("MOCK0001", "mock-1.pdf"),
                    _make_attachment("MOCK0002", "mock-2.pdf"),
                ],
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats2,
                [],
                download_workers=4,
            )
        self.assertEqual(len(mock_zot.dump_calls), 2)
        self.assertEqual(stats2["materialized_drive"], 2)

    def test_benchmark_100_missing_pdfs_achieves_at_least_3x_speedup(self):
        serial = bench.run_benchmark_case(file_count=100, latency_seconds=0.05, workers=1)
        parallel = bench.run_benchmark_case(file_count=100, latency_seconds=0.05, workers=4)

        self.assertEqual(serial["materialized_drive"], 100)
        self.assertEqual(serial["errors"], 0)
        self.assertEqual(serial["peak_in_flight"], 1)

        self.assertEqual(parallel["materialized_drive"], 100)
        self.assertEqual(parallel["errors"], 0)
        self.assertEqual(parallel["peak_in_flight"], 4)
        self.assertTrue(parallel["all_worker_clients_closed"])

        speedup = serial["elapsed_ms"] / parallel["elapsed_ms"]
        self.assertGreaterEqual(
            speedup,
            3.0,
            f"Expected >= 3.0x speedup on 100 PDFs @ 50ms, got {speedup:.2f}x "
            f"(serial={serial['elapsed_ms']:.1f}ms, parallel={parallel['elapsed_ms']:.1f}ms)",
        )

    def test_phase2_reuses_phase1_targets_on_steady_state_run(self):
        count = 25
        attachments = [_make_attachment(f"STDY{i:04d}", f"Paper_{i:02d}_Édition.pdf") for i in range(count)]
        drive_path_index: dict[str, str] = {}
        drive_path_aggressive_index: dict[str, str] = {}
        for item in attachments:
            fname = item["data"]["filename"]
            dest = str(self.target_folder / fname)
            drive_path_index[zsync.normalize_relative_path_key(fname)] = dest
            drive_path_aggressive_index[zsync.normalize_relative_path_aggressive_key(fname)] = dest

        stats = _empty_stats()
        main_zot = _FakeDownloadClient()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
            patch.object(zsync, "attachment_target_location", wraps=zsync.attachment_target_location) as spy_loc,
            patch.object(zsync, "normalize_relative_path_key", wraps=zsync.normalize_relative_path_key) as spy_norm,
            patch.object(
                zsync,
                "normalize_relative_path_aggressive_key",
                wraps=zsync.normalize_relative_path_aggressive_key,
            ) as spy_agg,
            patch.object(
                zsync,
                "resolve_local_storage_key_dir",
                wraps=zsync.resolve_local_storage_key_dir,
            ) as spy_local_dir,
        ):
            zsync.materialize_zotero_attachments_to_drive(
                main_zot,
                attachments,
                {},
                {},
                {},
                {},
                drive_path_index,
                drive_path_aggressive_index,
                {},
                {},
                stats,
                [],
                download_workers=1,
            )

        self.assertLessEqual(spy_loc.call_count, count)
        self.assertLessEqual(spy_norm.call_count, count)
        self.assertLessEqual(spy_agg.call_count, count)
        self.assertEqual(spy_loc.call_count, count)
        self.assertEqual(spy_norm.call_count, count)
        self.assertEqual(spy_agg.call_count, count)
        self.assertEqual(spy_local_dir.call_count, 0)
        self.assertEqual(main_zot.dump_calls, [])
        self.assertEqual(stats["materialized_drive"], 0)
        self.assertEqual(stats["errors"], 0)

    def test_phase2_reuses_phase1_targets_and_local_checks_on_missing_file_run(self):
        count = 12
        attachments = [_make_attachment(f"MISS{i:04d}", f"Missing_{i:02d}_Édition.pdf") for i in range(count)]
        # Pre-seed half of them in local storage so both cached-local and download paths are exercised
        for i in range(0, count, 2):
            key = attachments[i]["key"]
            fname = attachments[i]["data"]["filename"]
            local_pdf = self.local_storage / key / fname
            local_pdf.parent.mkdir(parents=True)
            local_pdf.write_bytes(f"%PDF-1.4 local {key}\n".encode())

        stats = _empty_stats()
        main_zot = _FakeDownloadClient()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(self.target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(self.local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
            patch.object(zsync, "attachment_target_location", wraps=zsync.attachment_target_location) as spy_loc,
            patch.object(zsync, "normalize_relative_path_key", wraps=zsync.normalize_relative_path_key) as spy_norm,
            patch.object(
                zsync,
                "normalize_relative_path_aggressive_key",
                wraps=zsync.normalize_relative_path_aggressive_key,
            ) as spy_agg,
            patch.object(
                zsync,
                "resolve_local_storage_key_dir",
                wraps=zsync.resolve_local_storage_key_dir,
            ) as spy_local_dir,
        ):
            zsync.materialize_zotero_attachments_to_drive(
                main_zot,
                attachments,
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                {},
                stats,
                [],
                download_workers=1,
            )

        self.assertLessEqual(spy_loc.call_count, count)
        self.assertLessEqual(spy_norm.call_count, count)
        self.assertLessEqual(spy_agg.call_count, count)
        # resolve_local_storage_key_dir is called once per attachment in Phase 1, plus once inside
        # download_zotero_attachment_to_local for each missing file (count // 2); Phase 2 adds 0 lookups.
        self.assertEqual(spy_local_dir.call_count, count + (count // 2))
        self.assertEqual(len(main_zot.dump_calls), count // 2)
        self.assertEqual(stats["downloaded_zotero"], count // 2)
        self.assertEqual(stats["materialized_drive"], count)
        self.assertEqual(stats["errors"], 0)


if __name__ == "__main__":
    unittest.main()
