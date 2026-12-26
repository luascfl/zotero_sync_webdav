import contextlib
import copy
import io
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import zotero_sync_webdav as zsync


class _MainThreadOnlyDict(dict):
    def __init__(self, main_thread: threading.Thread, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._main_thread = main_thread

    def __setitem__(self, key, value):
        if threading.current_thread() is not self._main_thread:
            raise AssertionError("pdf_title_cache mutated from worker thread")
        super().__setitem__(key, value)

    def update(self, *args, **kwargs):
        if threading.current_thread() is not self._main_thread:
            raise AssertionError("pdf_title_cache updated from worker thread")
        super().update(*args, **kwargs)


class _BatchFakeZotero:
    def __init__(self, items_by_key: dict[str, dict]):
        self._items = {k: copy.deepcopy(v) for k, v in items_by_key.items()}
        self.updated_batches: list[list[dict]] = []

    def items(self, itemKey: str = ""):
        keys = [k.strip() for k in itemKey.split(",") if k.strip()]
        return [copy.deepcopy(self._items[k]) for k in keys if k in self._items]

    def item(self, key: str):
        return copy.deepcopy(self._items[key])

    def update_items(self, payloads: list[dict]):
        self.updated_batches.append(copy.deepcopy(payloads))
        success: dict[str, str] = {}
        for idx, payload in enumerate(payloads):
            key = payload["key"]
            new_ver = int(payload.get("version", 1)) + 1
            stored = copy.deepcopy(payload)
            stored["version"] = new_ver
            self._items[key] = {"key": key, "version": new_ver, "data": stored}
            success[str(idx)] = key
        return {"success": success, "unchanged": {}, "failed": {}}


class _FakeDupZotero:
    def collections(self):
        return []

    def everything(self, payload):
        return payload


def _make_bad_post_rec_fixture(storage: Path, count: int, *, include_review: bool = True):
    items_by_key: dict[str, dict] = {}
    recognized_entries: list[dict] = []
    pdf_texts: dict[str, tuple[str, float]] = {}

    for idx in range(count):
        pkey = f"PPAR000{idx}"
        akey = f"AATT000{idx}"
        adir = storage / akey
        adir.mkdir(parents=True, exist_ok=True)
        fname = f"10000{idx}.pdf"
        pdf_path = adir / fname
        pdf_path.write_bytes(b"%PDF-1.4\n")
        # Stagger delays so later items finish earlier than earlier items to test deterministic ordering.
        delay = 0.04 if idx % 2 == 0 else 0.01
        pdf_texts[str(pdf_path)] = (f"Parallel Extracted Study Title Number {idx}\n\nAbstract\n", delay)

        items_by_key[pkey] = {
            "key": pkey,
            "version": 1,
            "data": {
                "key": pkey,
                "version": 1,
                "itemType": "webpage",
                "title": f"example.edu/uploads/doc-{idx}.pdf?native-view#",
                "url": f"https://example.edu/uploads/doc-{idx}.pdf?native-view#",
                "creators": [],
                "tags": [],
            },
        }
        items_by_key[akey] = {
            "key": akey,
            "version": 1,
            "data": {
                "key": akey,
                "version": 1,
                "parentItem": pkey,
                "itemType": "attachment",
                "linkMode": "imported_file",
                "contentType": "application/pdf",
                "filename": fname,
                "title": fname,
            },
        }
        recognized_entries.append(
            {
                "attachment_key": akey,
                "parent_key": pkey,
                "original_filename": fname,
                "recognized_parent_title": items_by_key[pkey]["data"]["title"],
            }
        )

    if include_review:
        for ridx in range(2):
            pkey = f"PREV000{ridx}"
            akey = f"AREV000{ridx}"
            adir = storage / akey
            adir.mkdir(parents=True, exist_ok=True)
            fname = f"Universidade Federal de Teste {ridx}.pdf"
            pdf_path = adir / fname
            pdf_path.write_bytes(b"%PDF-1.4\n")
            pdf_texts[str(pdf_path)] = ("", 0.02)
            items_by_key[pkey] = {
                "key": pkey,
                "version": 1,
                "data": {
                    "key": pkey,
                    "version": 1,
                    "itemType": "journalArticle",
                    "title": f"Universidade Federal de Teste {ridx}",
                    "creators": [],
                    "tags": [],
                },
            }
            items_by_key[akey] = {
                "key": akey,
                "version": 1,
                "data": {
                    "key": akey,
                    "version": 1,
                    "parentItem": pkey,
                    "itemType": "attachment",
                    "linkMode": "imported_file",
                    "contentType": "application/pdf",
                    "filename": fname,
                    "title": fname,
                },
            }
            recognized_entries.append(
                {
                    "attachment_key": akey,
                    "parent_key": pkey,
                    "original_filename": fname,
                    "recognized_parent_title": items_by_key[pkey]["data"]["title"],
                }
            )

    return items_by_key, recognized_entries, pdf_texts


class ParallelPdfPathsTests(unittest.TestCase):
    def test_reconcile_post_recognition_parallel_cache_main_thread_order_and_warm_cache(self):
        main_thread = threading.current_thread()
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            review_state_file = str(Path(temp_dir) / "title_review_state.json")
            items_by_key, recognized_entries, pdf_texts = _make_bad_post_rec_fixture(
                storage, 6, include_review=True
            )

            lock = threading.Lock()
            in_flight = 0
            max_in_flight = 0

            def fake_run(cmd, **_kwargs):
                nonlocal in_flight, max_in_flight
                with lock:
                    in_flight += 1
                    if in_flight > max_in_flight:
                        max_in_flight = in_flight
                try:
                    if cmd[0].endswith("pdftotext"):
                        pdf_arg = cmd[-2]
                        text, delay = pdf_texts[pdf_arg]
                        time.sleep(delay)
                        return subprocess.CompletedProcess(cmd, 0, stdout=text, stderr="")
                    if cmd[0].endswith("pdfinfo"):
                        return subprocess.CompletedProcess(cmd, 0, stdout="Pages: 5\n", stderr="")
                    raise AssertionError(f"Unexpected command: {cmd}")
                finally:
                    with lock:
                        in_flight -= 1

            which_calls: list[str] = []

            def fake_which(name: str):
                which_calls.append(name)
                return f"/usr/bin/{name}"

            cache = _MainThreadOnlyDict(main_thread)
            fake_zot_cold = _BatchFakeZotero(items_by_key)

            with (
                mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", review_state_file),
                mock.patch.object(zsync.shutil, "which", side_effect=fake_which),
                mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
                mock.patch.object(zsync, "_flush_attachment_filename_renames_batch"),
                self.assertLogs(level="WARNING") as cold_logs,
            ):
                repaired_cold = zsync._reconcile_post_recognition_titles_batch(
                    fake_zot_cold,
                    recognized_entries,
                    pdf_title_cache=cache,
                )

            self.assertEqual(repaired_cold, 6)
            self.assertGreater(max_in_flight, 1)
            self.assertLessEqual(max_in_flight, zsync.OCR_SCAN_WORKERS)
            self.assertEqual(which_calls, ["pdftotext", "pdfinfo"])
            self.assertEqual(len(cache), 8)

            # Deterministic order for pending_parent_updates and review_warnings.
            cold_keys = [p["key"] for p in fake_zot_cold.updated_batches[0]]
            self.assertEqual(
                cold_keys,
                [f"PPAR000{i}" for i in range(6)] + ["PREV0000", "PREV0001"],
            )
            cold_warning_lines = [line for line in cold_logs.output if "[TITULO-REVISAO]" in line]
            self.assertEqual(len(cold_warning_lines), 2)
            self.assertIn("PREV0000", cold_warning_lines[0])
            self.assertIn("PREV0001", cold_warning_lines[1])

            # Warm-cache run: zero subprocesses and zero ThreadPoolExecutor creation.
            fake_zot_warm = _BatchFakeZotero(items_by_key)
            with (
                mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                mock.patch.object(zsync, "TITLE_REVIEW_STATE_FILE", review_state_file),
                mock.patch.object(
                    zsync,
                    "ThreadPoolExecutor",
                    side_effect=AssertionError("ThreadPoolExecutor must not be created on warm cache"),
                ),
                mock.patch.object(
                    zsync.subprocess,
                    "run",
                    side_effect=AssertionError("subprocess.run must not be called on warm cache"),
                ),
                mock.patch.object(
                    zsync.shutil,
                    "which",
                    side_effect=AssertionError("shutil.which must not be called on warm cache"),
                ),
                mock.patch.object(zsync, "_flush_attachment_filename_renames_batch"),
                self.assertLogs(level="WARNING") as warm_logs,
            ):
                repaired_warm = zsync._reconcile_post_recognition_titles_batch(
                    fake_zot_warm,
                    recognized_entries,
                    pdf_title_cache=cache,
                )

            self.assertEqual(repaired_warm, repaired_cold)
            self.assertEqual(fake_zot_warm.updated_batches, fake_zot_cold.updated_batches)
            warm_warning_lines = [line for line in warm_logs.output if "[TITULO-REVISAO]" in line]
            self.assertEqual(warm_warning_lines, cold_warning_lines)

    def test_reconcile_post_recognition_preserves_monkeypatched_extractor_signature(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            items_by_key, recognized_entries, _ = _make_bad_post_rec_fixture(
                storage, 2, include_review=False
            )
            fake_zot = _BatchFakeZotero(items_by_key)
            seen_calls: list[tuple[str, bool]] = []

            def custom_extractor(pdf_path, *, rejected_titles=(), allow_pdf_metadata=True):
                seen_calls.append((pdf_path, allow_pdf_metadata))
                return "Custom Monkeypatched Title", "custom"

            with (
                mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                mock.patch.object(zsync, "extract_title_candidate_from_pdf", side_effect=custom_extractor),
                mock.patch.object(zsync, "_flush_attachment_filename_renames_batch"),
            ):
                repaired = zsync._reconcile_post_recognition_titles_batch(
                    fake_zot,
                    recognized_entries,
                    pdf_title_cache={},
                )

            self.assertEqual(repaired, 2)
            self.assertEqual(len(seen_calls), 2)

    def test_recognize_standalone_and_re_evaluate_propagate_and_persist_pdf_title_cache(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            cache_path = str(Path(temp_dir) / "pdf_title_cache.json")
            items_by_key, _, pdf_texts = _make_bad_post_rec_fixture(
                storage, 2, include_review=False
            )
            fake_zot = _BatchFakeZotero(items_by_key)
            standalone_atts = [
                {
                    "key": f"AATT000{i}",
                    "data": {
                        "key": f"AATT000{i}",
                        "itemType": "attachment",
                        "linkMode": "imported_file",
                        "contentType": "application/pdf",
                        "filename": f"10000{i}.pdf",
                    },
                }
                for i in range(2)
            ]
            created_parents = [
                {
                    "attachmentKey": f"AATT000{i}",
                    "parentKey": f"PPAR000{i}",
                    "parentTitle": items_by_key[f"PPAR000{i}"]["data"]["title"],
                    "source": "recognized",
                }
                for i in range(2)
            ]

            def fake_run(cmd, **_kwargs):
                if cmd[0].endswith("pdftotext"):
                    text, _ = pdf_texts[cmd[-2]]
                    return subprocess.CompletedProcess(cmd, 0, stdout=text, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="Pages: 3\n", stderr="")

            cache: dict[str, dict] = {}
            stats: dict = {}
            with (
                mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                mock.patch.object(zsync, "PDF_TITLE_CACHE_FILE", cache_path),
                mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True),
                mock.patch.object(
                    zsync,
                    "request_local_json",
                    return_value=(200, {"processed": 2, "skipped": 0, "createdParents": created_parents}),
                ),
                mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
                mock.patch.object(zsync, "_flush_attachment_filename_renames_batch"),
                mock.patch.object(zsync, "save_pdf_title_cache", wraps=zsync.save_pdf_title_cache) as mock_save,
            ):
                changed = zsync.recognize_standalone_pdf_attachments(
                    standalone_atts,
                    stats,
                    zot=fake_zot,
                    pdf_title_cache=cache,
                )

            self.assertTrue(changed)
            self.assertEqual(len(cache), 2)
            mock_save.assert_called_once()
            loaded = zsync.load_pdf_title_cache(cache_path)
            self.assertEqual(loaded, cache)

            # Second pass via re_evaluate_updated_content_metadata reuses warm cache without subprocesses or re-saving.
            fb_parent = {
                "key": "PFB00001",
                "version": 1,
                "data": {
                    "key": "PFB00001",
                    "version": 1,
                    "itemType": "document",
                    "title": "doc-0",
                    "creators": [],
                    "date": "",
                },
            }
            fb_att = copy.deepcopy(items_by_key["AATT0000"])
            fb_att["data"]["parentItem"] = "PFB00001"
            fake_zot2 = _BatchFakeZotero(items_by_key)
            parent_map = {"PFB00001": fb_parent}

            with (
                mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                mock.patch.object(zsync, "PDF_TITLE_CACHE_FILE", cache_path),
                mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True),
                mock.patch.object(
                    zsync,
                    "request_local_json",
                    return_value=(
                        200,
                        {
                            "processed": 1,
                            "createdParents": [
                                {
                                    "attachmentKey": "AATT0000",
                                    "parentKey": "PPAR0000",
                                    "parentTitle": items_by_key["PPAR0000"]["data"]["title"],
                                    "source": "rerecognized",
                                }
                            ],
                        },
                    ),
                ),
                mock.patch.object(
                    zsync.subprocess,
                    "run",
                    side_effect=AssertionError("warm cache should avoid subprocesses"),
                ),
                mock.patch.object(zsync, "_flush_attachment_filename_renames_batch"),
                mock.patch.object(zsync, "enforce_attachment_metadata_filenames"),
                mock.patch.object(zsync, "sync_title_review_tags"),
                mock.patch.object(zsync, "enrich_fallback_parents_from_catalog_card", return_value=[]),
                mock.patch.object(zsync, "save_pdf_title_cache") as mock_save2,
            ):
                changed2 = zsync.re_evaluate_updated_content_metadata(
                    fake_zot2,
                    ["AATT0000"],
                    [fb_att],
                    parent_map,
                    {},
                    pdf_title_cache=loaded,
                    catalog_card_cache={},
                )

            self.assertTrue(changed2)
            mock_save2.assert_not_called()

    def test_extract_pdf_content_preview_pdftotext_bin_parameter(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            key_dir = storage / "ABCD1234"
            key_dir.mkdir(parents=True)
            pdf_file = key_dir / "sample.pdf"
            pdf_file.write_bytes(b"%PDF-1.4\n")

            with mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)):
                # Default (_PDF_BIN_UNSET) invokes "pdftotext".
                with mock.patch.object(
                    zsync.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(["pdftotext"], 0, stdout="Line 1\nLine 2\n", stderr=""),
                ) as mock_run:
                    preview = zsync.extract_pdf_content_preview("ABCD1234", "sample.pdf")
                self.assertEqual(
                    preview,
                    {"status": "ok", "reason": "extracted", "text": "Line 1 | Line 2"},
                )
                self.assertEqual(mock_run.call_args.args[0][0], "pdftotext")

                # Explicit binary path invokes that binary.
                with mock.patch.object(
                    zsync.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(["/opt/bin/pdftotext"], 0, stdout="Custom Bin\n", stderr=""),
                ) as mock_run:
                    preview = zsync.extract_pdf_content_preview(
                        "ABCD1234",
                        "sample.pdf",
                        pdftotext_bin="/opt/bin/pdftotext",
                    )
                self.assertEqual(
                    preview,
                    {"status": "ok", "reason": "extracted", "text": "Custom Bin"},
                )
                self.assertEqual(mock_run.call_args.args[0][0], "/opt/bin/pdftotext")

                # pdftotext_bin=None skips subprocess and returns structured missing-binary result.
                with mock.patch.object(
                    zsync.subprocess,
                    "run",
                    side_effect=AssertionError("subprocess.run must not be called when pdftotext_bin is None"),
                ):
                    self.assertEqual(
                        zsync.extract_pdf_content_preview("ABCD1234", "sample.pdf", pdftotext_bin=None),
                        {
                            "status": "unverified",
                            "reason": "pdftotext_missing",
                            "text": zsync.i18n.t("dup.preview_pdftotext_missing"),
                        },
                    )
                    # Confinement/missing-file check still runs before binary check.
                    self.assertEqual(
                        zsync.extract_pdf_content_preview("ABCD1234", "../../escape.pdf", pdftotext_bin=None),
                        {
                            "status": "unverified",
                            "reason": "unsafe_path",
                            "text": zsync.i18n.t("dup.preview_missing_local"),
                        },
                    )

    def test_duplicate_cleanup_parallel_deduplicated_single_which_and_deterministic_order(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            drive_dir = Path(temp_dir) / "drive"
            drive_dir.mkdir()

            groups = []
            pdf_payloads: dict[str, tuple[str, float]] = {}

            # Create 4 groups with 8 unique PDFs plus 1 shared (key, filename) appearing in two groups.
            for gidx in range(4):
                keeper_key = f"KEEP000{gidx}"
                dup_key = f"DUPL000{gidx}"
                fname = f"paper_{gidx}.pdf"
                for akey, delay in ((keeper_key, 0.04), (dup_key, 0.01)):
                    adir = storage / akey
                    adir.mkdir(parents=True, exist_ok=True)
                    pdf = adir / fname
                    text = f"Content Group {gidx}" if (gidx != 2 or akey == keeper_key) else "Different Protected Text"
                    pdf.write_bytes(b"%PDF-1.4\n" + text.encode("utf-8"))
                    pdf_payloads[str(pdf)] = (text, delay)
                to_delete = [
                    {"key": dup_key, "filename": fname, "dateAdded": "2024-02-01T00:00:00Z", "parentItem": f"P{gidx}"}
                ]
                # Duplicate the first group's keeper into group 3 to test deduplication across groups.
                if gidx == 3:
                    to_delete.append(
                        {"key": "KEEP0000", "filename": "paper_0.pdf", "dateAdded": "2024-03-01T00:00:00Z", "parentItem": "P0"}
                    )
                groups.append(
                    {
                        "method": "filename",
                        "keeper": {
                            "key": keeper_key,
                            "filename": fname,
                            "dateAdded": "2024-01-01T00:00:00Z",
                            "parentItem": f"P{gidx}",
                        },
                        "to_delete": to_delete,
                    }
                )

            lock = threading.Lock()
            in_flight = 0
            max_in_flight = 0
            run_paths: list[str] = []

            def fake_run(cmd, **_kwargs):
                nonlocal in_flight, max_in_flight
                with lock:
                    in_flight += 1
                    if in_flight > max_in_flight:
                        max_in_flight = in_flight
                    run_paths.append(cmd[1])
                try:
                    text, delay = pdf_payloads[cmd[1]]
                    time.sleep(delay)
                    return subprocess.CompletedProcess(cmd, 0, stdout=text + "\n", stderr="")
                finally:
                    with lock:
                        in_flight -= 1

            which_calls: list[str] = []

            def fake_which(name: str):
                which_calls.append(name)
                return f"/usr/bin/{name}"

            out = io.StringIO()
            with (
                mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                mock.patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
                mock.patch.object(zsync, "connect_zotero_client", return_value=_FakeDupZotero()),
                mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})),
                mock.patch.object(zsync, "build_duplicate_groups", return_value=groups),
                mock.patch.object(zsync.shutil, "which", side_effect=fake_which),
                mock.patch.object(zsync.subprocess, "run", side_effect=fake_run),
                contextlib.redirect_stdout(out),
            ):
                zsync.run_duplicate_cleanup_mode(execute=False)

            self.assertEqual(which_calls, ["pdftotext"])
            # 8 unique (key, filename) pairs across 9 total references -> deduplicated to 8 calls.
            self.assertEqual(len(run_paths), 8)
            self.assertGreater(max_in_flight, 1)
            self.assertLessEqual(max_in_flight, zsync.OCR_SCAN_WORKERS)

            output = out.getvalue()
            # Group order is preserved deterministically.
            positions = [output.index(f"paper_{i}.pdf") for i in range(4)]
            self.assertEqual(positions, sorted(positions))
            self.assertIn("3 confirmed duplicate attachment(s) for Zotero trash", output)
            self.assertIn("2 protected due to different content", output)

    def test_benchmark_parallel_speedup_over_serial_for_multi_pdf_batches(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            storage = Path(temp_dir) / "storage"
            drive_dir = Path(temp_dir) / "drive"
            drive_dir.mkdir()
            items_by_key, recognized_entries, pdf_texts = _make_bad_post_rec_fixture(
                storage, 8, include_review=False
            )
            # Uniform 30ms simulated pdftotext latency per PDF -> 8 * 30ms = 240ms serial vs ~60ms parallel.
            fixed_delay = 0.03

            def fake_title_run(cmd, **_kwargs):
                if cmd[0].endswith("pdftotext"):
                    time.sleep(fixed_delay)
                    text, _ = pdf_texts[cmd[-2]]
                    return subprocess.CompletedProcess(cmd, 0, stdout=text, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="Pages: 2\n", stderr="")

            def run_reconcile(workers: int):
                fake_zot = _BatchFakeZotero(items_by_key)
                t0 = time.perf_counter()
                with (
                    mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                    mock.patch.object(zsync, "OCR_SCAN_WORKERS", workers),
                    mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                    mock.patch.object(zsync.subprocess, "run", side_effect=fake_title_run),
                    mock.patch.object(zsync, "_flush_attachment_filename_renames_batch"),
                ):
                    count = zsync._reconcile_post_recognition_titles_batch(
                        fake_zot,
                        recognized_entries,
                        pdf_title_cache={},
                    )
                return time.perf_counter() - t0, count, fake_zot.updated_batches

            serial_t, serial_count, serial_updates = run_reconcile(1)
            parallel_t, parallel_count, parallel_updates = run_reconcile(4)

            self.assertEqual(parallel_count, serial_count)
            self.assertEqual(parallel_updates, serial_updates)
            self.assertLess(parallel_t, serial_t * 0.65)

            # Duplicate cleanup benchmark with 8 unique PDFs.
            dup_groups = []
            for gidx in range(4):
                k1, k2 = f"AATT000{gidx * 2}", f"AATT000{gidx * 2 + 1}"
                f1, f2 = f"10000{gidx * 2}.pdf", f"10000{gidx * 2 + 1}.pdf"
                dup_groups.append(
                    {
                        "method": "filename",
                        "keeper": {"key": k1, "filename": f1, "dateAdded": "2024-01-01T00:00:00Z", "parentItem": "P1"},
                        "to_delete": [{"key": k2, "filename": f2, "dateAdded": "2024-02-01T00:00:00Z", "parentItem": "P2"}],
                    }
                )

            def fake_preview_run(cmd, **_kwargs):
                time.sleep(fixed_delay)
                return subprocess.CompletedProcess(cmd, 0, stdout=f"Preview {Path(cmd[1]).name}\n", stderr="")

            def run_dup(workers: int):
                out = io.StringIO()
                t0 = time.perf_counter()
                with (
                    mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage)),
                    mock.patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
                    mock.patch.object(zsync, "OCR_SCAN_WORKERS", workers),
                    mock.patch.object(zsync, "connect_zotero_client", return_value=_FakeDupZotero()),
                    mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})),
                    mock.patch.object(zsync, "build_duplicate_groups", return_value=dup_groups),
                    mock.patch.object(zsync.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"),
                    mock.patch.object(zsync.subprocess, "run", side_effect=fake_preview_run),
                    contextlib.redirect_stdout(out),
                ):
                    zsync.run_duplicate_cleanup_mode(execute=False)
                return time.perf_counter() - t0, out.getvalue()

            dup_serial_t, dup_serial_out = run_dup(1)
            dup_parallel_t, dup_parallel_out = run_dup(4)

            self.assertEqual(dup_parallel_out, dup_serial_out)
            self.assertLess(dup_parallel_t, dup_serial_t * 0.65)


if __name__ == "__main__":
    unittest.main()
