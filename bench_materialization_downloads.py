#!/usr/bin/env python3
"""Offline benchmark comparing serial vs bounded parallel attachment materialization downloads."""
from __future__ import annotations

import os
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import zotero_sync_webdav as zsync


DEFAULT_FILE_COUNT = 100
DEFAULT_LATENCY_SECONDS = 0.05


class _SimulatedDownloadClient:
    """Thread-safe simulated Pyzotero client for offline materialization benchmarks."""

    def __init__(
        self,
        *,
        latency_seconds: float,
        metrics_lock: threading.Lock,
        metrics: dict[str, int],
        backoff_gate: zsync.WebCacheBackoffGate | None = None,
    ) -> None:
        self._latency_seconds = latency_seconds
        self._metrics_lock = metrics_lock
        self._metrics = metrics
        self.closed = False
        self.client = self
        if backoff_gate is not None:
            backoff_gate.attach(self)

    def _set_backoff(self, duration: str | float) -> None:
        return None

    def _check_backoff(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    def dump(self, key: str, filename: str | None = None, path: str | None = None) -> None:
        assert filename is not None and path is not None
        with self._metrics_lock:
            self._metrics["in_flight"] += 1
            if self._metrics["in_flight"] > self._metrics["peak_in_flight"]:
                self._metrics["peak_in_flight"] = self._metrics["in_flight"]
        try:
            if self._latency_seconds > 0:
                time.sleep(self._latency_seconds)
            out_path = Path(path) / filename
            out_path.write_bytes(f"%PDF-1.4 benchmark {key}\n".encode("utf-8"))
        finally:
            with self._metrics_lock:
                self._metrics["in_flight"] -= 1
                self._metrics["downloads"] += 1


def run_benchmark_case(
    file_count: int = DEFAULT_FILE_COUNT,
    latency_seconds: float = DEFAULT_LATENCY_SECONDS,
    workers: int = 4,
) -> dict[str, float | int]:
    """Run materialize_zotero_attachments_to_drive with simulated dump latency."""
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        target_folder = root / "drive"
        local_storage = root / "storage"
        target_folder.mkdir()
        local_storage.mkdir()

        attachments = [
            {
                "key": f"BENCH{idx:03d}",
                "data": {
                    "key": f"BENCH{idx:03d}",
                    "itemType": "attachment",
                    "contentType": "application/pdf",
                    "filename": f"paper-{idx:03d}.pdf",
                    "dateModified": "2026-12-01T12:00:00Z",
                },
            }
            for idx in range(file_count)
        ]

        metrics_lock = threading.Lock()
        metrics = {"in_flight": 0, "peak_in_flight": 0, "downloads": 0}
        created_clients: list[_SimulatedDownloadClient] = []

        def make_client(gate: zsync.WebCacheBackoffGate | None = None) -> _SimulatedDownloadClient:
            client = _SimulatedDownloadClient(
                latency_seconds=latency_seconds,
                metrics_lock=metrics_lock,
                metrics=metrics,
                backoff_gate=gate,
            )
            with metrics_lock:
                created_clients.append(client)
            return client

        main_client = make_client(None)
        stats = {
            "downloaded_zotero": 0,
            "local_copies": 0,
            "materialized_drive": 0,
            "errors": 0,
            "mtime_ties": 0,
        }

        started = time.perf_counter()
        with (
            patch.object(zsync, "TARGET_FOLDER", str(target_folder)),
            patch.object(zsync, "LOCAL_COPY_DIR", str(local_storage)),
            patch.object(zsync, "HASH_CACHE", {}),
            patch.dict(os.environ, {"ZOTERO_MATERIALIZE_DOWNLOAD_WORKERS": str(workers)}),
        ):
            zsync.materialize_zotero_attachments_to_drive(
                main_client,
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
                download_workers=workers,
                worker_client_factory=make_client,
            )
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        return {
            "workers": workers,
            "file_count": file_count,
            "latency_ms": latency_seconds * 1000.0,
            "elapsed_ms": elapsed_ms,
            "peak_in_flight": metrics["peak_in_flight"],
            "downloads": metrics["downloads"],
            "materialized_drive": stats["materialized_drive"],
            "errors": stats["errors"],
            "worker_clients_created": max(0, len(created_clients) - 1),
            "all_worker_clients_closed": all(c.closed for c in created_clients[1:]),
        }


def main() -> None:
    serial = run_benchmark_case(workers=1)
    parallel = run_benchmark_case(workers=4)
    speedup = serial["elapsed_ms"] / parallel["elapsed_ms"] if parallel["elapsed_ms"] > 0 else 0.0
    print(
        f"Serial (1 worker):   {serial['elapsed_ms']:7.1f} ms "
        f"(peak={serial['peak_in_flight']}, materialized={serial['materialized_drive']}, errors={serial['errors']})"
    )
    print(
        f"Parallel (4 workers): {parallel['elapsed_ms']:7.1f} ms "
        f"(peak={parallel['peak_in_flight']}, materialized={parallel['materialized_drive']}, errors={parallel['errors']})"
    )
    print(f"Speedup: {speedup:.2f}x")


if __name__ == "__main__":
    main()
