#!/usr/bin/env python3
"""Before-and-after benchmark for Zotero Web Cache candidate building."""
from __future__ import annotations

import os
import random
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import zotero_sync_webdav as zsync


BUDGET_BYTES = zsync.WEB_CACHE_BUDGET_BYTES
ATTACHMENT_COUNT = 5_000
MIN_SIZE_BYTES = 2 * 1024 * 1024
MAX_SIZE_BYTES = 10 * 1024 * 1024
SEED = 20261220


class _CountingDirEntry:
    def __init__(self, entry: os.DirEntry[str], counts: Counter[str]) -> None:
        self._entry = entry
        self._counts = counts

    @property
    def name(self) -> str:
        return self._entry.name

    @property
    def path(self) -> str:
        return self._entry.path

    def is_symlink(self) -> bool:
        return self._entry.is_symlink()

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        return self._entry.is_file(follow_symlinks=follow_symlinks)

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        self._counts["DirEntry.stat"] += 1
        return self._entry.stat(follow_symlinks=follow_symlinks)


class _CountingScandir:
    def __init__(self, real_iter: object, counts: Counter[str]) -> None:
        self._real_iter = real_iter
        self._counts = counts

    def __enter__(self) -> _CountingScandir:
        self._real_iter.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool | None:
        return self._real_iter.__exit__(exc_type, exc, tb)

    def __iter__(self):
        for entry in self._real_iter:
            yield _CountingDirEntry(entry, self._counts)


@contextmanager
def count_fs_calls():
    counts: Counter[str] = Counter()
    real_scandir = os.scandir
    real_lstat = os.lstat
    real_stat = os.stat
    real_isfile = os.path.isfile
    real_isdir = os.path.isdir
    real_getsize = os.path.getsize
    real_resolve = Path.resolve

    def wrapped_scandir(path="."):
        counts["os.scandir"] += 1
        return _CountingScandir(real_scandir(path), counts)

    def wrapped_lstat(path, *args, **kwargs):
        counts["os.lstat"] += 1
        return real_lstat(path, *args, **kwargs)

    def wrapped_stat(path, *args, **kwargs):
        counts["os.stat"] += 1
        return real_stat(path, *args, **kwargs)

    def wrapped_isfile(path):
        counts["os.path.isfile"] += 1
        return real_isfile(path)

    def wrapped_isdir(path):
        counts["os.path.isdir"] += 1
        return real_isdir(path)

    def wrapped_getsize(path):
        counts["os.path.getsize"] += 1
        return real_getsize(path)

    def wrapped_resolve(self, strict=False):
        counts["Path.resolve"] += 1
        return real_resolve(self, strict=strict)

    with (
        patch.object(os, "scandir", side_effect=wrapped_scandir),
        patch.object(os, "lstat", side_effect=wrapped_lstat),
        patch.object(os, "stat", side_effect=wrapped_stat),
        patch.object(os.path, "isfile", side_effect=wrapped_isfile),
        patch.object(os.path, "isdir", side_effect=wrapped_isdir),
        patch.object(os.path, "getsize", side_effect=wrapped_getsize),
        patch.object(Path, "resolve", autospec=True, side_effect=wrapped_resolve),
    ):
        yield counts


def build_fixture(storage_dir: Path, count: int) -> list[dict]:
    rng = random.Random(SEED)
    attachments: list[dict] = []
    for index in range(count):
        key = f"PDF{index:05d}"
        key_dir = storage_dir / key
        key_dir.mkdir()
        pdf_path = key_dir / f"paper-{index:05d}.pdf"
        size_bytes = rng.randint(MIN_SIZE_BYTES, MAX_SIZE_BYTES)
        with open(pdf_path, "wb") as fh:
            fh.truncate(size_bytes)

        day = (index % 28) + 1
        month = ((index // 28) % 12) + 1
        year = 2020 + (index // (28 * 12))
        attachments.append(
            {
                "key": key,
                "data": {
                    "key": key,
                    "itemType": "attachment",
                    "contentType": "application/pdf",
                    "linkMode": "imported_file",
                    "filename": pdf_path.name,
                    "dateAdded": f"{year:04d}-{month:02d}-{day:02d}T{index % 24:02d}:{index % 60:02d}:00Z",
                },
            }
        )
    rng.shuffle(attachments)
    return attachments


def run_case(label: str, attachments: list[dict], *, budget_bytes: int | None) -> None:
    started = time.perf_counter_ns()
    candidates = zsync.build_web_cache_candidates(
        attachments,
        {},
        budget_bytes=budget_bytes,
    )
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000

    with count_fs_calls() as fs_counts:
        zsync.build_web_cache_candidates(
            attachments,
            {},
            budget_bytes=budget_bytes,
        )

    selected, selected_bytes = zsync.select_recent_web_cache_candidates(
        candidates,
        BUDGET_BYTES,
    )
    total_fs_calls = sum(fs_counts.values())
    print(f"[{label}] elapsed_ms={elapsed_ms:.3f}")
    print(f"[{label}] fs_calls={total_fs_calls} breakdown={dict(sorted(fs_counts.items()))}")
    print(
        f"[{label}] candidates={len(candidates)} selected={len(selected)} "
        f"selected_bytes={selected_bytes}"
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        storage_dir = root / "storage"
        target_dir = root / "target"
        storage_dir.mkdir()
        target_dir.mkdir()
        attachments = build_fixture(storage_dir, ATTACHMENT_COUNT)

        with (
            patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
            patch.object(zsync, "TARGET_FOLDER", str(target_dir)),
        ):
            run_case("before_full_scan", attachments, budget_bytes=None)
            run_case("after_lazy_budget", attachments, budget_bytes=BUDGET_BYTES)


if __name__ == "__main__":
    main()
