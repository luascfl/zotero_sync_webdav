import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import zotero_sync_webdav as zsync  # noqa: E402


def _make_pdf_att(key: str, filename: str, parent_key: str = "") -> dict:
    return {
        "key": key,
        "version": 1,
        "data": {
            "key": key,
            "itemType": "attachment",
            "linkMode": "imported_file",
            "contentType": "application/pdf",
            "filename": filename,
            "title": filename,
            "parentItem": parent_key,
        },
    }


def _make_parent(key: str, collections: list[str]) -> dict:
    return {
        "key": key,
        "version": 1,
        "data": {
            "key": key,
            "itemType": "journalArticle",
            "title": f"Parent {key}",
            "collections": collections,
        },
    }


def _make_collection_map(mapping: dict[str, str]) -> dict[str, dict]:
    return {
        key: {"key": key, "name": path, "relative_path": path, "parent": None}
        for key, path in mapping.items()
    }


class DriveOcrShortcutsTest(unittest.TestCase):
    def test_resolve_rclone_remote_for_path_parses_escaped_mounts_and_override(self):
        mounts = (
            "tmpfs /tmp tmpfs rw 0 0\n"
            r"Google\040Drive: /home/lucas/Google\040Drive fuse.rclone rw,nosuid 0 0"
            "\n"
            r"Other\040Remote:sub /home/lucas/Other fuse.rclone rw 0 0"
            "\n"
        )
        self.assertEqual(
            zsync.resolve_rclone_remote_for_path(
                "/home/lucas/Google Drive/zoterodb",
                mounts_text=mounts,
            ),
            ("Google Drive:", "zoterodb"),
        )
        self.assertEqual(
            zsync.resolve_rclone_remote_for_path(
                "/home/lucas/Other/nested/dir",
                mounts_text=mounts,
            ),
            ("Other Remote:", "sub/nested/dir"),
        )
        self.assertIsNone(
            zsync.resolve_rclone_remote_for_path(
                "/home/lucas/local_dir",
                mounts_text=mounts,
            )
        )
        self.assertEqual(
            zsync.resolve_rclone_remote_for_path(
                "/anywhere",
                mounts_text=mounts,
                remote_override="Custom Drive:zoterodb/",
            ),
            ("Custom Drive:", "zoterodb"),
        )

    def test_root_ocr_folder_is_excluded_but_nested_ocr_subcollection_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root_ocr = root / "OCR"
            root_ocr.mkdir()
            (root_ocr / "shortcut_copy.pdf").write_bytes(b"%PDF-1.4\n")

            col_dir = root / "Disciplina"
            nested_ocr = col_dir / "OCR"
            nested_ocr.mkdir(parents=True)
            real_pdf = col_dir / "artigo.pdf"
            nested_pdf = nested_ocr / "interno.pdf"
            real_pdf.write_bytes(b"%PDF-1.4\n")
            nested_pdf.write_bytes(b"%PDF-1.4\n")

            stats = {}
            collected = zsync.collect_all_pdfs(str(root), stats)
            collected_rels = {
                os.path.relpath(p, str(root)).replace("\\", "/") for p in collected
            }
            self.assertEqual(
                collected_rels,
                {"Disciplina/artigo.pdf", "Disciplina/OCR/interno.pdf"},
            )

            dirs_from_walk = zsync.collect_nonempty_directory_paths(str(root))
            self.assertEqual(dirs_from_walk, ["Disciplina", "Disciplina/OCR"])

            dirs_from_files = zsync.nonempty_directory_paths_from_files(
                str(root),
                [
                    str(root_ocr / "shortcut_copy.pdf"),
                    str(real_pdf),
                    str(nested_pdf),
                ],
            )
            self.assertEqual(dirs_from_files, ["Disciplina", "Disciplina/OCR"])

            # Root OCR must never be flagged as an empty orphan folder even when empty.
            (root_ocr / "shortcut_copy.pdf").unlink()
            dups, orphans = zsync.find_empty_and_duplicate_drive_folders(str(root), {}, {})
            self.assertEqual(dups, [])
            self.assertEqual(orphans, [])

            # Deduplication walker must also skip root OCR.
            with mock.patch.object(zsync, "get_registered_folders", return_value={}):
                scan = zsync.DriveScan(str(root), {})
                zsync.preprocess_drive_duplicate_folders(str(root), {}, drive_scan=scan)
                self.assertTrue(root_ocr.is_dir())
                self.assertEqual(
                    {
                        os.path.relpath(p, str(root)).replace("\\", "/")
                        for p in scan.paths()
                    },
                    {"Disciplina/artigo.pdf", "Disciplina/OCR/interno.pdf"},
                )

    def test_build_drive_ocr_shortcut_plan_dedupes_and_disambiguates_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "PastaA" / "scan.pdf"
            p2 = root / "PastaB" / "scan.pdf"
            p3 = root / "PastaC" / "unico.pdf"
            p_ocr = root / "OCR" / "ignorar.pdf"
            for p in (p1, p2, p3, p_ocr):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"%PDF-1.4\n")

            attachments = [
                _make_pdf_att("ATT1", "scan.pdf", "PAR1"),
                _make_pdf_att("ATT2", "scan.pdf", "PAR2"),
                _make_pdf_att("ATT3", "scan.pdf", "PAR1"),  # duplicate relpath
                _make_pdf_att("ATT4", "unico.pdf", "PAR3"),
                _make_pdf_att("ATT5", "ignorar.pdf", ""),
            ]
            parents = {
                "PAR1": _make_parent("PAR1", ["C1"]),
                "PAR2": _make_parent("PAR2", ["C2"]),
                "PAR3": _make_parent("PAR3", ["C3"]),
            }
            cols = _make_collection_map({"C1": "PastaA", "C2": "PastaB", "C3": "PastaC"})
            no_ocr = [
                {"attachment_key": "ATT1", "filename": "scan.pdf"},
                {"attachment_key": "ATT2", "filename": "scan.pdf"},
                {"attachment_key": "ATT3", "filename": "scan.pdf"},
                {"attachment_key": "ATT4", "filename": "unico.pdf"},
                {"attachment_key": "ATT5", "filename": "ignorar.pdf"},
            ]
            plan = zsync.build_drive_ocr_shortcut_plan(
                no_ocr,
                str(root),
                attachments,
                parents,
                cols,
                [str(p1), str(p2), str(p3), str(p_ocr)],
            )
            self.assertEqual(
                plan,
                {
                    "scan - PastaA.pdf": "PastaA/scan.pdf",
                    "scan - PastaB.pdf": "PastaB/scan.pdf",
                    "unico.pdf": "PastaC/unico.pdf",
                },
            )

    def test_sync_drive_no_ocr_shortcut_folder_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = str(root / "state.json")
            p1 = root / "ColA" / "a.pdf"
            p2 = root / "ColB" / "b.pdf"
            p1.parent.mkdir(parents=True)
            p2.parent.mkdir(parents=True)
            p1.write_bytes(b"%PDF-1.4\n")
            p2.write_bytes(b"%PDF-1.4\n")

            attachments = [
                _make_pdf_att("A1", "a.pdf", "P1"),
                _make_pdf_att("B1", "b.pdf", "P2"),
            ]
            parents = {
                "P1": _make_parent("P1", ["C1"]),
                "P2": _make_parent("P2", ["C2"]),
            }
            cols = _make_collection_map({"C1": "ColA", "C2": "ColB"})
            drive_paths = [str(p1), str(p2)]
            mounts = "Google\\040Drive: /fake/Google\\040Drive fuse.rclone rw 0 0\n"

            remote_exists = {"value": False}
            remote_entries: dict[str, dict] = {}
            commands: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                commands.append(list(cmd))
                op = cmd[1]
                if op == "lsjson":
                    self.assertEqual(cmd[-2], "--")
                    if not remote_exists["value"]:
                        return subprocess.CompletedProcess(
                            cmd, 3, stdout="", stderr="ERROR : directory not found"
                        )
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(list(remote_entries.values())), stderr=""
                    )
                if op == "mkdir":
                    self.assertEqual(cmd[2], "--")
                    remote_exists["value"] = True
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if op == "backend" and cmd[2] == "shortcut":
                    self.assertEqual(cmd[3], "--")
                    dst_name = os.path.basename(cmd[6])
                    remote_entries[dst_name] = {
                        "Name": dst_name,
                        "IsDir": False,
                        "ID": f"target_{dst_name}\tshort_{dst_name}",
                    }
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if op == "deletefile":
                    self.assertEqual(cmd[2], "--")
                    dst_name = os.path.basename(cmd[3])
                    remote_entries.pop(dst_name, None)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if op == "delete":
                    self.assertEqual(cmd[-2], "--")
                    for raw_name in (kwargs.get("input") or "").splitlines():
                        if raw_name:
                            remote_entries.pop(raw_name, None)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if op == "purge":
                    self.assertEqual(cmd[2], "--")
                    remote_entries.clear()
                    remote_exists["value"] = False
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if op == "rmdir":
                    self.assertEqual(cmd[2], "--")
                    if not remote_entries:
                        remote_exists["value"] = False
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not empty")
                raise AssertionError(f"Unexpected command: {cmd}")

            common = dict(
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=state_path,
                run_cmd=fake_run,
                max_workers=2,
            )

            # 1) Create folder and both shortcuts.
            stats1 = {}
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [{"attachment_key": "A1", "filename": "a.pdf"}, {"attachment_key": "B1", "filename": "b.pdf"}],
                attachments,
                parents,
                cols,
                drive_paths,
                stats1,
                **common,
            )
            self.assertTrue(remote_exists["value"])
            self.assertEqual(set(remote_entries), {"a.pdf", "b.pdf"})
            self.assertEqual(
                (stats1["no_ocr_shortcuts_total"], stats1["no_ocr_shortcuts_created"], stats1["no_ocr_shortcuts_removed"], stats1["no_ocr_shortcuts_errors"]),
                (2, 2, 0, 0),
            )

            # 2) Steady-state idempotency: no mkdir, create, or delete.
            commands.clear()
            stats2 = {}
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [{"attachment_key": "A1", "filename": "a.pdf"}, {"attachment_key": "B1", "filename": "b.pdf"}],
                attachments,
                parents,
                cols,
                drive_paths,
                stats2,
                **common,
            )
            self.assertEqual([c[1] for c in commands], ["lsjson"])
            self.assertEqual(
                (stats2["no_ocr_shortcuts_total"], stats2["no_ocr_shortcuts_created"], stats2["no_ocr_shortcuts_removed"]),
                (2, 0, 0),
            )

            # 3) Move a.pdf to ColC and remove b.pdf -> b.pdf deleted, a.pdf recreated for new relpath.
            p1_moved = root / "ColC" / "a.pdf"
            p1_moved.parent.mkdir(parents=True)
            p1.rename(p1_moved)
            parents["P1"]["data"]["collections"] = ["C3"]
            cols["C3"] = {"key": "C3", "name": "ColC", "relative_path": "ColC", "parent": None}
            commands.clear()
            stats3 = {}
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [{"attachment_key": "A1", "filename": "a.pdf"}],
                attachments,
                parents,
                cols,
                [str(p1_moved), str(p2)],
                stats3,
                **common,
            )
            self.assertEqual(set(remote_entries), {"a.pdf"})
            self.assertEqual(stats3["no_ocr_shortcuts_removed"], 2)
            self.assertEqual(stats3["no_ocr_shortcuts_created"], 1)
            recreate_cmds = [c for c in commands if c[1] == "backend"]
            self.assertEqual(recreate_cmds[0][3], "--")
            self.assertEqual(recreate_cmds[0][5], "zoterodb/ColC/a.pdf")
            self.assertEqual(recreate_cmds[0][6], "zoterodb/OCR/a.pdf")

            # 4) Real non-shortcut file placed in OCR/ must never be deleted and keeps folder.
            remote_entries["manual.txt"] = {"Name": "manual.txt", "IsDir": False, "ID": "real_file_id"}
            commands.clear()
            stats4 = {}
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [],
                attachments,
                parents,
                cols,
                [str(p1_moved), str(p2)],
                stats4,
                **common,
            )
            self.assertEqual(set(remote_entries), {"manual.txt"})
            self.assertTrue(remote_exists["value"])
            self.assertEqual(stats4["no_ocr_shortcuts_removed"], 1)
            self.assertEqual(stats4["no_ocr_folder_removed"], 0)
            self.assertFalse(any(c[1] == "rmdir" for c in commands))

            # 5) Without non-shortcut files and 0 PDFs lacking OCR -> folder removed.
            remote_entries.clear()
            remote_entries["a.pdf"] = {"Name": "a.pdf", "IsDir": False, "ID": "t\ts"}
            commands.clear()
            stats5 = {}
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [],
                attachments,
                parents,
                cols,
                [str(p1_moved), str(p2)],
                stats5,
                **common,
            )
            self.assertFalse(remote_exists["value"])
            self.assertEqual(stats5["no_ocr_shortcuts_removed"], 1)
            self.assertEqual(stats5["no_ocr_folder_removed"], 1)
            self.assertEqual(
                zsync.load_drive_ocr_shortcut_state_record(state_path),
                ({}, False),
            )

    def test_sync_drive_no_ocr_shortcut_folder_skips_empty_drive_and_non_rclone(self):
        called = []

        def fail_run(cmd, **kwargs):
            called.append(cmd)
            raise AssertionError("Should not invoke rclone")

        stats = {}
        r1 = zsync.sync_drive_no_ocr_shortcut_folder(
            "/tmp/nonexistent",
            [],
            [],
            {},
            {},
            [],
            stats,
            rclone_bin="/usr/bin/rclone",
            remote_override="Google Drive:zoterodb",
            run_cmd=fail_run,
        )
        self.assertEqual(r1, {"skipped": True, "reason": "empty_drive"})

        r2 = zsync.sync_drive_no_ocr_shortcut_folder(
            "/tmp/local_folder",
            [],
            [],
            {},
            {},
            ["/tmp/local_folder/a.pdf"],
            stats,
            rclone_bin="/usr/bin/rclone",
            mounts_text="tmpfs /tmp tmpfs rw 0 0\n",
            remote_override="",
            run_cmd=fail_run,
        )
        self.assertEqual(r2, {"skipped": True, "reason": "not_rclone_mount"})
        self.assertEqual(called, [])

    def test_resolve_rclone_remote_rejects_leading_hyphen_and_control_chars(self):
        invalid_overrides = [
            "-bad:sub",
            "--config=/tmp/evil:",
            "bad\tname:sub",
            "bad\nname:sub",
            "bad\rname:sub",
            "bad\x00name:sub",
            "bad\x7fname:sub",
            "bad\t:sub",
        ]
        for override in invalid_overrides:
            with self.subTest(override=override):
                with self.assertLogs(level="WARNING") as cm:
                    self.assertIsNone(
                        zsync.resolve_rclone_remote_for_path(
                            "/anywhere",
                            remote_override=override,
                        )
                    )
                self.assertTrue(any("ZOTERO_SYNC_RCLONE_REMOTE" in msg for msg in cm.output))

        # Valid remotes with spaces remain accepted.
        self.assertEqual(
            zsync.resolve_rclone_remote_for_path(
                "/anywhere",
                remote_override="Google Drive:",
            ),
            ("Google Drive:", ""),
        )

        # Invalid remote names in /proc/mounts are also rejected.
        bad_mounts = (
            "-evil: /home/lucas/Evil fuse.rclone rw 0 0\n"
            r"Bad\011Remote: /home/lucas/Tab fuse.rclone rw 0 0"
            "\n"
        )
        with self.assertLogs(level="WARNING"):
            self.assertIsNone(
                zsync.resolve_rclone_remote_for_path(
                    "/home/lucas/Evil/zoterodb",
                    mounts_text=bad_mounts,
                )
            )
        with self.assertLogs(level="WARNING"):
            self.assertIsNone(
                zsync.resolve_rclone_remote_for_path(
                    "/home/lucas/Tab/zoterodb",
                    mounts_text=bad_mounts,
                )
            )

    def test_leading_hyphen_drive_paths_cannot_inject_rclone_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drive_root = root / "drive"
            drive_root.mkdir()
            f1 = drive_root / "--dry-run.pdf"
            f2 = drive_root / "--log-file=canary" / "paper.pdf"
            f2.parent.mkdir(parents=True)
            f1.write_bytes(b"%PDF-1.4\n")
            f2.write_bytes(b"%PDF-1.4\n")

            log_path = root / "rclone_calls.jsonl"
            stub_rclone = root / "stub_rclone.py"
            stub_rclone.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                f"with open({str(log_path)!r}, 'a', encoding='utf-8') as fh:\n"
                "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "if sys.argv[1] == 'lsjson':\n"
                "    sys.stderr.write('ERROR : directory not found\\n')\n"
                "    sys.exit(3)\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            stub_rclone.chmod(0o755)

            attachments = [
                _make_pdf_att("ATT1", "--dry-run.pdf"),
                _make_pdf_att("ATT2", "paper.pdf"),
            ]
            no_ocr_entries = [
                {"attachment_key": "ATT1", "filename": "--dry-run.pdf"},
                {"attachment_key": "ATT2", "filename": "paper.pdf"},
            ]
            state_file = str(root / "state.json")
            stats = {}
            result = zsync.sync_drive_no_ocr_shortcut_folder(
                str(drive_root),
                no_ocr_entries,
                attachments,
                {},
                {},
                [str(f1), str(f2)],
                stats,
                rclone_bin=str(stub_rclone),
                remote_override="Google Drive:",
                state_path=state_file,
                max_workers=1,
            )
            self.assertFalse(result["skipped"])
            self.assertEqual(result["created"], 2)

            recorded = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertTrue(recorded)
            shortcut_calls = [argv for argv in recorded if argv[:2] == ["backend", "shortcut"]]
            self.assertEqual(len(shortcut_calls), 2)
            for argv in shortcut_calls:
                self.assertIn("--", argv)
                sep_idx = argv.index("--")
                self.assertEqual(sep_idx, 2)
                for idx, token in enumerate(argv):
                    if token != "--" and token.startswith("-"):
                        self.assertGreater(idx, sep_idx)

            lsjson_calls = [argv for argv in recorded if argv[0] == "lsjson"]
            mkdir_calls = [argv for argv in recorded if argv[0] == "mkdir"]
            self.assertEqual(len(lsjson_calls), 1)
            self.assertEqual(lsjson_calls[0][-2:], ["--", "Google Drive:OCR"])
            self.assertEqual(len(mkdir_calls), 1)
            self.assertEqual(mkdir_calls[0], ["mkdir", "--", "Google Drive:OCR"])

    def test_lsjson_traversal_and_invalid_names_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = str(root / "state.json")
            p1 = root / "valid.pdf"
            p1.write_bytes(b"%PDF-1.4\n")
            commands: list[tuple[list[str], str | None]] = []

            lsjson_payload = [
                {"Name": "../victim.pdf", "IsDir": False, "ID": "t1\ts1"},
                {"Name": "sub/nested.pdf", "IsDir": False, "ID": "t2\ts2"},
                {"Name": "sub\\nested.pdf", "IsDir": False, "ID": "t3\ts3"},
                {"Name": ".", "IsDir": False, "ID": "t4\ts4"},
                {"Name": "..", "IsDir": False, "ID": "t5\ts5"},
                {"Name": "-flag.pdf", "IsDir": False, "ID": "t6\ts6"},
                {"Name": "", "IsDir": False, "ID": "t7\ts7"},
                {"Name": "stale.pdf", "IsDir": False, "ID": "t8\ts8"},
            ]

            def fake_run_purge_fallback(cmd, **kwargs):
                commands.append((list(cmd), kwargs.get("input")))
                op = cmd[1]
                if op == "lsjson":
                    self.assertEqual(cmd[-2], "--")
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(lsjson_payload), stderr=""
                    )
                if op == "purge":
                    self.assertEqual(cmd[2], "--")
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="purge failed")
                if op == "deletefile":
                    self.assertEqual(cmd[2], "--")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if op == "rmdir":
                    self.assertEqual(cmd[2], "--")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            stats = {}
            with self.assertLogs(level="WARNING"):
                result = zsync.sync_drive_no_ocr_shortcut_folder(
                    str(root),
                    [],
                    [],
                    {},
                    {},
                    [str(p1)],
                    stats,
                    rclone_bin="/usr/bin/rclone",
                    remote_override="Google Drive:",
                    state_path=state_path,
                    run_cmd=fake_run_purge_fallback,
                    max_workers=1,
                )
            self.assertEqual(result["removed"], 1)
            purge_cmds = [c for c, _ in commands if c[1] == "purge"]
            self.assertEqual(purge_cmds, [["/usr/bin/rclone", "purge", "--", "Google Drive:OCR"]])
            delete_cmds = [c for c, _ in commands if c[1] == "deletefile"]
            self.assertEqual(delete_cmds, [["/usr/bin/rclone", "deletefile", "--", "Google Drive:OCR/stale.pdf"]])
            rmdir_cmds = [c for c, _ in commands if c[1] == "rmdir"]
            self.assertEqual(rmdir_cmds, [["/usr/bin/rclone", "rmdir", "--", "Google Drive:OCR"]])

            # Also verify batched delete stdin only receives safe shortcut names.
            batch_commands: list[tuple[list[str], str | None]] = []
            batch_payload = lsjson_payload + [
                {"Name": "manual.txt", "IsDir": False, "ID": "real_file_id"},
            ]

            def fake_run_batch(cmd, **kwargs):
                batch_commands.append((list(cmd), kwargs.get("input")))
                op = cmd[1]
                if op == "lsjson":
                    self.assertEqual(cmd[-2], "--")
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(batch_payload), stderr=""
                    )
                if op == "delete":
                    self.assertEqual(cmd[-2], "--")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            batch_stats = {}
            with self.assertLogs(level="WARNING"):
                batch_result = zsync.sync_drive_no_ocr_shortcut_folder(
                    str(root),
                    [],
                    [],
                    {},
                    {},
                    [str(p1)],
                    batch_stats,
                    rclone_bin="/usr/bin/rclone",
                    remote_override="Google Drive:",
                    state_path=str(root / "state_batch.json"),
                    run_cmd=fake_run_batch,
                    max_workers=1,
                )
            self.assertEqual(batch_result["removed"], 1)
            batch_delete_calls = [(c, inp) for c, inp in batch_commands if c[1] == "delete"]
            self.assertEqual(
                batch_delete_calls,
                [(
                    [
                        "/usr/bin/rclone",
                        "delete",
                        "--no-traverse",
                        "--files-from-raw",
                        "-",
                        "--",
                        "Google Drive:OCR",
                    ],
                    "stale.pdf\n",
                )],
            )

    def test_drive_ocr_shortcut_state_record_persists_folder_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = str(Path(tmp) / "state.json")

            # Missing file -> empty dict and folder_exists=None.
            self.assertEqual(zsync.load_drive_ocr_shortcut_state_record(state_path), ({}, None))

            # Legacy payload without folder_exists -> folder_exists=None.
            Path(state_path).write_text(
                json.dumps(
                    {
                        "version": zsync.DRIVE_OCR_SHORTCUT_STATE_VERSION,
                        "shortcuts": {"a.pdf": {"relpath": "Col/a.pdf"}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                zsync.load_drive_ocr_shortcut_state_record(state_path),
                ({"a.pdf": {"relpath": "Col/a.pdf"}}, None),
            )

            # Saving with folder_exists=False persists boolean False.
            zsync.save_drive_ocr_shortcut_state({}, path=state_path, folder_exists=False)
            raw = json.loads(Path(state_path).read_text(encoding="utf-8"))
            self.assertIs(raw["folder_exists"], False)
            self.assertEqual(zsync.load_drive_ocr_shortcut_state_record(state_path), ({}, False))

            # Saving with folder_exists=True persists boolean True.
            zsync.save_drive_ocr_shortcut_state(
                {"b.pdf": {"relpath": "Col/b.pdf"}},
                path=state_path,
                folder_exists=True,
            )
            self.assertEqual(
                zsync.load_drive_ocr_shortcut_state_record(state_path),
                ({"b.pdf": {"relpath": "Col/b.pdf"}}, True),
            )

    def test_empty_steady_state_cycles_gate_lsjson_after_cold_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = str(root / "state.json")
            p1 = root / "ColA" / "a.pdf"
            p1.parent.mkdir(parents=True)
            p1.write_bytes(b"%PDF-1.4\n")
            mounts = "Google\\040Drive: /fake/Google\\040Drive fuse.rclone rw 0 0\n"

            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(list(cmd))
                if cmd[1] == "lsjson":
                    return subprocess.CompletedProcess(
                        cmd, 3, stdout="", stderr="ERROR : directory not found"
                    )
                raise AssertionError(f"Unexpected command: {cmd}")

            per_cycle_calls: list[int] = []
            for _ in range(10):
                before = len(calls)
                stats = {}
                res = zsync.sync_drive_no_ocr_shortcut_folder(
                    str(root),
                    [],
                    [],
                    {},
                    {},
                    [str(p1)],
                    stats,
                    rclone_bin="/usr/bin/rclone",
                    remote_override="Google Drive:zoterodb",
                    mounts_text=mounts,
                    state_path=state_path,
                    run_cmd=fake_run,
                )
                per_cycle_calls.append(len(calls) - before)
                self.assertEqual(
                    res,
                    {"skipped": False, "folder_removed": False, "created": 0, "removed": 0},
                )
                self.assertEqual(stats["no_ocr_shortcuts_total"], 0)

            self.assertEqual(per_cycle_calls, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            self.assertEqual(calls, [[
                "/usr/bin/rclone",
                "lsjson",
                "--max-depth",
                "1",
                "--no-modtime",
                "--no-mimetype",
                "--",
                "Google Drive:zoterodb/OCR",
            ]])
            self.assertEqual(zsync.load_drive_ocr_shortcut_state_record(state_path), ({}, False))

    def test_non_shortcut_entry_keeps_folder_exists_true_for_subsequent_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = str(root / "state.json")
            p1 = root / "ColA" / "a.pdf"
            p1.parent.mkdir(parents=True)
            p1.write_bytes(b"%PDF-1.4\n")
            mounts = "Google\\040Drive: /fake/Google\\040Drive fuse.rclone rw 0 0\n"

            remote_entries = {
                "manual.txt": {"Name": "manual.txt", "IsDir": False, "ID": "real_file_id"},
                "old.pdf": {"Name": "old.pdf", "IsDir": False, "ID": "t1\ts1"},
            }
            calls: list[tuple[list[str], str | None]] = []

            def fake_run(cmd, **kwargs):
                calls.append((list(cmd), kwargs.get("input")))
                op = cmd[1]
                if op == "lsjson":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(list(remote_entries.values())), stderr=""
                    )
                if op == "delete":
                    for raw_name in (kwargs.get("input") or "").splitlines():
                        if raw_name:
                            remote_entries.pop(raw_name, None)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            # Cycle 1: removes shortcut via batched delete, keeps folder, persists folder_exists=True.
            stats1 = {}
            res1 = zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [],
                [],
                {},
                {},
                [str(p1)],
                stats1,
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=state_path,
                run_cmd=fake_run,
            )
            self.assertEqual(res1, {"skipped": False, "folder_removed": False, "created": 0, "removed": 1})
            self.assertEqual([c[0][1] for c in calls], ["lsjson", "delete"])
            self.assertEqual(calls[1][1], "old.pdf\n")
            self.assertEqual(set(remote_entries), {"manual.txt"})
            self.assertEqual(zsync.load_drive_ocr_shortcut_state_record(state_path), ({}, True))

            # Cycle 2: folder_exists=True prevents short-circuiting, so lsjson still runs.
            calls.clear()
            stats2 = {}
            res2 = zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [],
                [],
                {},
                {},
                [str(p1)],
                stats2,
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=state_path,
                run_cmd=fake_run,
            )
            self.assertEqual(res2, {"skipped": False, "folder_removed": False, "created": 0, "removed": 0})
            self.assertEqual([c[0][1] for c in calls], ["lsjson"])

    def test_clearing_100_shortcuts_uses_single_purge_and_falls_back_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = str(root / "state.json")
            p1 = root / "ColA" / "a.pdf"
            p1.parent.mkdir(parents=True)
            p1.write_bytes(b"%PDF-1.4\n")
            mounts = "Google\\040Drive: /fake/Google\\040Drive fuse.rclone rw 0 0\n"

            remote_entries = {
                f"s_{i:03d}.pdf": {"Name": f"s_{i:03d}.pdf", "IsDir": False, "ID": f"t{i}\ts{i}"}
                for i in range(100)
            }
            zsync.save_drive_ocr_shortcut_state(
                {name: {"relpath": f"ColA/{name}"} for name in remote_entries},
                path=state_path,
                folder_exists=True,
            )
            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(list(cmd))
                op = cmd[1]
                if op == "lsjson":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(list(remote_entries.values())), stderr=""
                    )
                if op == "purge":
                    remote_entries.clear()
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            stats = {}
            res = zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [],
                [],
                {},
                {},
                [str(p1)],
                stats,
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=state_path,
                run_cmd=fake_run,
            )
            self.assertEqual(len(calls), 2)
            self.assertEqual([c[1] for c in calls], ["lsjson", "purge"])
            self.assertEqual(calls[1], ["/usr/bin/rclone", "purge", "--", "Google Drive:zoterodb/OCR"])
            self.assertEqual(res, {"skipped": False, "folder_removed": True, "created": 0, "removed": 100})
            self.assertEqual(stats["no_ocr_shortcuts_removed"], 100)
            self.assertEqual(stats["no_ocr_folder_removed"], 1)
            self.assertEqual(stats["no_ocr_shortcuts_errors"], 0)
            self.assertEqual(zsync.load_drive_ocr_shortcut_state_record(state_path), ({}, False))

            # Fallback when purge returns non-zero: falls back to per-shortcut deletefile + rmdir.
            state_fallback = str(root / "state_fallback.json")
            fb_entries = {
                "ok.pdf": {"Name": "ok.pdf", "IsDir": False, "ID": "t1\ts1"},
                "fail.pdf": {"Name": "fail.pdf", "IsDir": False, "ID": "t2\ts2"},
            }
            zsync.save_drive_ocr_shortcut_state(
                {
                    "ok.pdf": {"relpath": "ColA/ok.pdf"},
                    "fail.pdf": {"relpath": "ColA/fail.pdf"},
                },
                path=state_fallback,
                folder_exists=True,
            )
            fb_calls: list[list[str]] = []

            def fake_run_purge_fail(cmd, **kwargs):
                fb_calls.append(list(cmd))
                op = cmd[1]
                if op == "lsjson":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(list(fb_entries.values())), stderr=""
                    )
                if op == "purge":
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="purge failed")
                if op == "deletefile":
                    self.assertEqual(cmd[2], "--")
                    name = os.path.basename(cmd[3])
                    if name == "fail.pdf":
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="permission denied")
                    fb_entries.pop(name, None)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            fb_stats = {}
            fb_res = zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [],
                [],
                {},
                {},
                [str(p1)],
                fb_stats,
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=state_fallback,
                run_cmd=fake_run_purge_fail,
                max_workers=2,
            )
            self.assertEqual(fb_res, {"skipped": False, "folder_removed": False, "created": 0, "removed": 1})
            self.assertEqual(fb_stats["no_ocr_shortcuts_removed"], 1)
            self.assertEqual(fb_stats["no_ocr_shortcuts_errors"], 1)
            self.assertEqual(fb_stats["no_ocr_folder_removed"], 0)
            self.assertEqual(
                zsync.load_drive_ocr_shortcut_state_record(state_fallback),
                ({"fail.pdf": {"relpath": "ColA/fail.pdf"}}, True),
            )
            self.assertTrue(any(c[1] == "purge" for c in fb_calls))
            self.assertEqual(sum(1 for c in fb_calls if c[1] == "deletefile"), 2)
            self.assertFalse(any(c[1] == "rmdir" for c in fb_calls))

    def test_purge_fallback_runs_rmdir_and_clears_state_when_all_deletes_succeed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = str(root / "state.json")
            p1 = root / "ColA" / "a.pdf"
            p1.parent.mkdir(parents=True)
            p1.write_bytes(b"%PDF-1.4\n")
            mounts = "Google\\040Drive: /fake/Google\\040Drive fuse.rclone rw 0 0\n"

            remote_entries = {
                "a.pdf": {"Name": "a.pdf", "IsDir": False, "ID": "t1\ts1"},
                "b.pdf": {"Name": "b.pdf", "IsDir": False, "ID": "t2\ts2"},
            }
            zsync.save_drive_ocr_shortcut_state(
                {
                    "a.pdf": {"relpath": "ColA/a.pdf"},
                    "b.pdf": {"relpath": "ColA/b.pdf"},
                },
                path=state_path,
                folder_exists=True,
            )
            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(list(cmd))
                op = cmd[1]
                if op == "lsjson":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(list(remote_entries.values())), stderr=""
                    )
                if op == "purge":
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="purge failed")
                if op == "deletefile":
                    self.assertEqual(cmd[2], "--")
                    name = os.path.basename(cmd[3])
                    remote_entries.pop(name, None)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if op == "rmdir":
                    self.assertEqual(cmd, ["/usr/bin/rclone", "rmdir", "--", "Google Drive:zoterodb/OCR"])
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            stats = {}
            res = zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [],
                [],
                {},
                {},
                [str(p1)],
                stats,
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=state_path,
                run_cmd=fake_run,
                max_workers=2,
            )
            self.assertEqual(res, {"skipped": False, "folder_removed": True, "created": 0, "removed": 2})
            self.assertEqual(stats["no_ocr_shortcuts_removed"], 2)
            self.assertEqual(stats["no_ocr_folder_removed"], 1)
            self.assertEqual(stats["no_ocr_shortcuts_errors"], 0)
            self.assertEqual(zsync.load_drive_ocr_shortcut_state_record(state_path), ({}, False))
            self.assertEqual([c[1] for c in calls[:2]], ["lsjson", "purge"])
            self.assertEqual(sum(1 for c in calls if c[1] == "deletefile"), 2)
            self.assertEqual([c[1] for c in calls[-1:]], ["rmdir"])

    def test_pruning_100_obsolete_shortcuts_uses_batched_delete_and_preserves_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = str(root / "state.json")
            mounts = "Google\\040Drive: /fake/Google\\040Drive fuse.rclone rw 0 0\n"
            cols = _make_collection_map({"C1": "ColA"})
            attachments = []
            parents = {}
            drive_paths = []
            no_ocr = []
            remote_entries: dict[str, dict] = {}
            cached_state: dict[str, dict] = {}

            for i in range(5):
                fn = f"keep_{i}.pdf"
                p = root / "ColA" / fn
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"%PDF-1.4\n")
                drive_paths.append(str(p))
                attachments.append(_make_pdf_att(f"A{i}", fn, f"P{i}"))
                parents[f"P{i}"] = _make_parent(f"P{i}", ["C1"])
                no_ocr.append({"attachment_key": f"A{i}", "filename": fn})
                remote_entries[fn] = {"Name": fn, "IsDir": False, "ID": f"tk{i}\tsk{i}"}
                cached_state[fn] = {"relpath": f"ColA/{fn}"}

            obsolete_names = [f"old_{i:03d}.pdf" for i in range(97)] + [
                "#hash_comment.pdf",
                ";semicolon_comment.pdf",
                "glob_[1]*.pdf",
            ]
            for i, fn in enumerate(obsolete_names):
                remote_entries[fn] = {"Name": fn, "IsDir": False, "ID": f"to{i}\tso{i}"}
                cached_state[fn] = {"relpath": f"ColA/{fn}"}

            zsync.save_drive_ocr_shortcut_state(cached_state, path=state_path, folder_exists=True)

            calls: list[tuple[list[str], str | None]] = []

            def fake_run(cmd, **kwargs):
                calls.append((list(cmd), kwargs.get("input")))
                op = cmd[1]
                if op == "lsjson":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(list(remote_entries.values())), stderr=""
                    )
                if op == "delete":
                    for raw_name in (kwargs.get("input") or "").splitlines():
                        if raw_name:
                            remote_entries.pop(raw_name, None)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            stats = {}
            res = zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                no_ocr,
                attachments,
                parents,
                cols,
                drive_paths,
                stats,
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=state_path,
                run_cmd=fake_run,
            )
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][0][1], "lsjson")
            self.assertEqual(
                calls[1][0],
                [
                    "/usr/bin/rclone",
                    "delete",
                    "--no-traverse",
                    "--files-from-raw",
                    "-",
                    "--",
                    "Google Drive:zoterodb/OCR",
                ],
            )
            self.assertEqual(calls[1][1], "\n".join(sorted(obsolete_names)) + "\n")
            self.assertEqual(
                res,
                {"skipped": False, "folder_removed": False, "created": 0, "removed": 100, "total": 5},
            )
            self.assertEqual(stats["no_ocr_shortcuts_removed"], 100)
            self.assertEqual(stats["no_ocr_shortcuts_errors"], 0)
            self.assertEqual(set(remote_entries), {f"keep_{i}.pdf" for i in range(5)})

            # Fallback when batched delete returns non-zero: exact error and state preservation.
            fb_state_path = str(root / "state_prune_fb.json")
            fb_remote = {
                "keep_0.pdf": {"Name": "keep_0.pdf", "IsDir": False, "ID": "tk0\tsk0"},
                "obsolete_ok.pdf": {"Name": "obsolete_ok.pdf", "IsDir": False, "ID": "to1\tso1"},
                "obsolete_fail.pdf": {"Name": "obsolete_fail.pdf", "IsDir": False, "ID": "to2\tso2"},
            }
            zsync.save_drive_ocr_shortcut_state(
                {
                    "keep_0.pdf": {"relpath": "ColA/keep_0.pdf"},
                    "obsolete_ok.pdf": {"relpath": "ColA/obsolete_ok.pdf"},
                    "obsolete_fail.pdf": {"relpath": "ColA/obsolete_fail.pdf"},
                },
                path=fb_state_path,
                folder_exists=True,
            )
            fb_calls: list[list[str]] = []

            def fake_run_delete_fail(cmd, **kwargs):
                fb_calls.append(list(cmd))
                op = cmd[1]
                if op == "lsjson":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(list(fb_remote.values())), stderr=""
                    )
                if op == "delete":
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="batch delete failed")
                if op == "deletefile":
                    self.assertEqual(cmd[2], "--")
                    name = os.path.basename(cmd[3])
                    if name == "obsolete_fail.pdf":
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="locked")
                    fb_remote.pop(name, None)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            fb_stats = {}
            fb_res = zsync.sync_drive_no_ocr_shortcut_folder(
                str(root),
                [no_ocr[0]],
                [attachments[0]],
                {"P0": parents["P0"]},
                cols,
                [drive_paths[0]],
                fb_stats,
                rclone_bin="/usr/bin/rclone",
                remote_override="Google Drive:zoterodb",
                mounts_text=mounts,
                state_path=fb_state_path,
                run_cmd=fake_run_delete_fail,
                max_workers=2,
            )
            self.assertEqual(
                fb_res,
                {"skipped": False, "folder_removed": False, "created": 0, "removed": 1, "total": 2},
            )
            self.assertEqual(fb_stats["no_ocr_shortcuts_removed"], 1)
            self.assertEqual(fb_stats["no_ocr_shortcuts_errors"], 1)
            self.assertEqual(fb_stats["no_ocr_shortcuts_total"], 2)
            self.assertEqual(
                zsync.load_drive_ocr_shortcut_state_record(fb_state_path),
                (
                    {
                        "keep_0.pdf": {"relpath": "ColA/keep_0.pdf"},
                        "obsolete_fail.pdf": {"relpath": "ColA/obsolete_fail.pdf"},
                    },
                    True,
                ),
            )
            self.assertEqual(fb_calls[0][1], "lsjson")
            self.assertEqual(fb_calls[1][1], "delete")
            self.assertEqual(sum(1 for c in fb_calls if c[1] == "deletefile"), 2)

    def test_resolve_drive_indexes_reuses_precomputed_or_builds(self):
        precomputed = ({"a": "/x/a.pdf"}, {"a": "/x/a.pdf"}, {"a": "/x/a.pdf"}, {"a": "/x/a.pdf"})
        with mock.patch.object(
            zsync,
            "build_drive_name_path_indexes",
            side_effect=AssertionError("Should not rebuild when drive_indexes is provided"),
        ):
            self.assertIs(
                zsync._resolve_drive_indexes("/tmp/root", ["/tmp/root/a.pdf"], precomputed),
                precomputed,
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "Col" / "doc.pdf"
            p1.parent.mkdir(parents=True)
            p1.write_bytes(b"%PDF-1.4\n")
            with mock.patch.object(
                zsync,
                "build_drive_name_path_indexes",
                wraps=zsync.build_drive_name_path_indexes,
            ) as build_mock:
                resolved = zsync._resolve_drive_indexes(str(root), [str(p1)], None)
                build_mock.assert_called_once_with(str(root), [str(p1)])
                self.assertEqual(len(resolved), 4)
                self.assertEqual(
                    resolved[2].get(zsync.normalize_relative_path_key("Col/doc.pdf")),
                    str(p1),
                )

    def test_resolve_attachment_drive_path_four_tier_precedence_and_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Order matters: PastaA appears first so drive_name_index points to PastaA/shared.pdf.
            other_shared = root / "PastaA" / "shared.pdf"
            exact_shared = root / "PastaB" / "shared.pdf"
            agg_path_other = root / "Outra" / "Relatório: 2026!.pdf"
            agg_path_target = root / "PastaC" / "Relatorio 2026.pdf"
            name_only_file = root / "Movido" / "exato.pdf"
            agg_name_file = root / "Arquivo" / "Texto Final (v2).pdf"
            for p in (
                other_shared,
                exact_shared,
                agg_path_other,
                agg_path_target,
                name_only_file,
                agg_name_file,
            ):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"%PDF-1.4\n")

            drive_paths = [
                str(other_shared),
                str(exact_shared),
                str(agg_path_other),
                str(agg_path_target),
                str(name_only_file),
                str(agg_name_file),
            ]
            drive_indexes = zsync.build_drive_name_path_indexes(str(root), drive_paths)
            parents = {
                "P_EXACT": _make_parent("P_EXACT", ["C_B"]),
                "P_AGG_PATH": _make_parent("P_AGG_PATH", ["C_C"]),
                "P_NAME": _make_parent("P_NAME", ["C_D"]),
                "P_AGG_NAME": _make_parent("P_AGG_NAME", ["C_E"]),
            }
            cols = _make_collection_map(
                {
                    "C_B": "PastaB",
                    "C_C": "PastaC",
                    "C_D": "Esperada",
                    "C_E": "Esperada",
                }
            )

            # Tier 1: exact normalized relative path wins over earlier basename match.
            att_tier1 = _make_pdf_att("T1", "shared.pdf", "P_EXACT")
            self.assertEqual(
                zsync._resolve_attachment_drive_path(
                    att_tier1, "shared.pdf", str(root), parents, cols, drive_indexes
                ),
                (str(exact_shared), "PastaB/shared.pdf"),
            )

            # Tier 2: aggressive relative path wins over exact filename in another folder.
            att_tier2 = _make_pdf_att("T2", "Relatório: 2026!.pdf", "P_AGG_PATH")
            self.assertEqual(
                zsync._resolve_attachment_drive_path(
                    att_tier2, "Relatório: 2026!.pdf", str(root), parents, cols, drive_indexes
                ),
                (str(agg_path_target), "PastaC/Relatorio 2026.pdf"),
            )

            # Tier 3: exact normalized filename fallback when moved to another folder.
            att_tier3 = _make_pdf_att("T3", "exato.pdf", "P_NAME")
            self.assertEqual(
                zsync._resolve_attachment_drive_path(
                    att_tier3, "exato.pdf", str(root), parents, cols, drive_indexes
                ),
                (str(name_only_file), "Movido/exato.pdf"),
            )

            # Tier 4: aggressive filename fallback when moved and accents/punctuation differ.
            att_tier4 = _make_pdf_att("T4", "Téxto Final [v2].pdf", "P_AGG_NAME")
            self.assertEqual(
                zsync._resolve_attachment_drive_path(
                    att_tier4, "Téxto Final [v2].pdf", str(root), parents, cols, drive_indexes
                ),
                (str(agg_name_file), "Arquivo/Texto Final (v2).pdf"),
            )

            # Miss: returns None when unmatched in all four tiers.
            att_miss = _make_pdf_att("TMISS", "inexistente.pdf", "P_NAME")
            self.assertIsNone(
                zsync._resolve_attachment_drive_path(
                    att_miss, "inexistente.pdf", str(root), parents, cols, drive_indexes
                )
            )

    def test_build_drive_ocr_shortcut_plan_skips_index_build_when_empty(self):
        with mock.patch.object(
            zsync,
            "build_drive_name_path_indexes",
            side_effect=AssertionError("Should not build indexes on empty input"),
        ):
            self.assertEqual(
                zsync.build_drive_ocr_shortcut_plan([], "/tmp/root", [], {}, {}, ["/tmp/root/a.pdf"]),
                {},
            )
            self.assertEqual(
                zsync.build_drive_ocr_shortcut_plan(
                    [{"attachment_key": "A1", "filename": "a.pdf"}],
                    "/tmp/root",
                    [_make_pdf_att("A1", "a.pdf")],
                    {},
                    {},
                    [],
                ),
                {},
            )

    def test_build_synced_pdf_ledger_entries_parity_with_shortcut_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_a = root / "PastaA" / "scan.pdf"
            p_b = root / "PastaB" / "scan.pdf"
            p_moved = root / "Outro" / "movido.pdf"
            p_agg = root / "Arquivo" / "Artigo Especial (1).pdf"
            local_fallback = root / "_local" / "movido.pdf"
            for p in (p_a, p_b, p_moved, p_agg, local_fallback):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"%PDF-1.4\n")

            deleted_att = _make_pdf_att("DEL1", "scan.pdf", "PAR1")
            deleted_att["data"]["deleted"] = True
            non_pdf_att = {
                "key": "TXT1",
                "version": 1,
                "data": {
                    "key": "TXT1",
                    "itemType": "attachment",
                    "contentType": "text/plain",
                    "filename": "notes.txt",
                },
            }
            attachments = [
                _make_pdf_att("ATT1", "scan.pdf", "PAR1"),
                _make_pdf_att("ATT2", "scan.pdf", "PAR2"),
                _make_pdf_att("ATT3", "movido.pdf", "PAR3"),
                _make_pdf_att("ATT4", "Artígo Especial [1].pdf", "PAR3"),
                _make_pdf_att("MISS", "ausente.pdf", "PAR3"),
                deleted_att,
                non_pdf_att,
            ]
            parents = {
                "PAR1": _make_parent("PAR1", ["C1"]),
                "PAR2": _make_parent("PAR2", ["C2"]),
                "PAR3": _make_parent("PAR3", ["C3"]),
            }
            cols = _make_collection_map({"C1": "PastaA", "C2": "PastaB", "C3": "PastaC"})
            drive_paths = [str(p_a), str(p_b), str(p_moved), str(p_agg)]
            precomputed = zsync.build_drive_name_path_indexes(str(root), drive_paths)

            no_ocr = [
                {"attachment_key": key, "filename": att["data"]["filename"]}
                for att in attachments
                for key in [att["key"]]
            ]
            shortcut_plan = zsync.build_drive_ocr_shortcut_plan(
                no_ocr,
                str(root),
                attachments,
                parents,
                cols,
                drive_paths,
                drive_indexes=precomputed,
            )

            fake_hashes = {
                str(p_a): "hash_a",
                str(p_b): "hash_b",
                str(local_fallback): "hash_local_fallback",
                str(p_agg): "hash_agg",
            }

            def fake_get_cached_hash(path, _cache, stat_result=None):
                return fake_hashes.get(path)

            stat_calls = []

            def fake_stat_lookup(path):
                stat_calls.append(path)
                if path == str(p_moved):
                    return None
                return os.stat(path)

            with mock.patch.object(zsync, "get_cached_hash", side_effect=fake_get_cached_hash):
                ledger = zsync.build_synced_pdf_ledger_entries(
                    str(root),
                    attachments,
                    parents,
                    cols,
                    drive_paths,
                    {"ATT3": str(local_fallback)},
                    drive_indexes=precomputed,
                    stat_lookup=fake_stat_lookup,
                )

            self.assertEqual(set(ledger.keys()), {"ATT1", "ATT2", "ATT3", "ATT4"})
            self.assertEqual(
                {entry["relative_path"] for entry in ledger.values()},
                set(shortcut_plan.values()),
            )
            self.assertEqual(
                ledger["ATT1"],
                {
                    "relative_path": "PastaA/scan.pdf",
                    "filename": "scan.pdf",
                    "parent_key": "PAR1",
                    "hash": "hash_a",
                },
            )
            self.assertEqual(
                ledger["ATT2"],
                {
                    "relative_path": "PastaB/scan.pdf",
                    "filename": "scan.pdf",
                    "parent_key": "PAR2",
                    "hash": "hash_b",
                },
            )
            self.assertEqual(
                ledger["ATT3"],
                {
                    "relative_path": "Outro/movido.pdf",
                    "filename": "movido.pdf",
                    "parent_key": "PAR3",
                    "hash": "hash_local_fallback",
                },
            )
            self.assertEqual(
                ledger["ATT4"],
                {
                    "relative_path": "Arquivo/Artigo Especial (1).pdf",
                    "filename": "Artígo Especial [1].pdf",
                    "parent_key": "PAR3",
                    "hash": "hash_agg",
                },
            )
            self.assertEqual(len(stat_calls), 4)


class DriveOcrShortcutErrorPropagationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "drive"
        self.log_dir = Path(self.tmp.name) / "logs"
        self.state_path = str(Path(self.tmp.name) / "state.json")
        self.root.mkdir()
        self.log_dir.mkdir()
        log_patcher = mock.patch.object(zsync, "LOG_DIR", str(self.log_dir))
        log_patcher.start()
        self.addCleanup(log_patcher.stop)
        zsync.RUN.reset()
        self.addCleanup(zsync.RUN.reset)

        self.p1 = self.root / "ColA" / "a.pdf"
        self.p2 = self.root / "ColB" / "b.pdf"
        self.p1.parent.mkdir(parents=True)
        self.p2.parent.mkdir(parents=True)
        self.p1.write_bytes(b"%PDF-1.4\n")
        self.p2.write_bytes(b"%PDF-1.4\n")

        self.attachments = [
            _make_pdf_att("A1", "a.pdf", "P1"),
            _make_pdf_att("B1", "b.pdf", "P2"),
        ]
        self.parents = {
            "P1": _make_parent("P1", ["C1"]),
            "P2": _make_parent("P2", ["C2"]),
        }
        self.cols = _make_collection_map({"C1": "ColA", "C2": "ColB"})
        self.drive_paths = [str(self.p1), str(self.p2)]
        self.mounts = "Google\\040Drive: /fake/Google\\040Drive fuse.rclone rw 0 0\n"

    def _event_rows(self) -> list[dict]:
        path = Path(zsync.events_file_path())
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def _common_kwargs(self, run_cmd):
        return dict(
            rclone_bin="/usr/bin/rclone",
            remote_override="Google Drive:zoterodb",
            mounts_text=self.mounts,
            state_path=self.state_path,
            run_cmd=run_cmd,
            max_workers=2,
        )

    def _assert_error_propagated(self, stats: dict, expected_count: int, expected_op: str):
        self.assertEqual(stats["no_ocr_shortcuts_errors"], expected_count)
        self.assertEqual(stats["errors"], expected_count)
        self.assertTrue(stats.get("last_error"))
        self.assertEqual(zsync.RUN.counts.get("ZSW-OCR-001"), expected_count)

        rows = self._event_rows()
        self.assertEqual(len(rows), expected_count)
        for row in rows:
            self.assertEqual(row["code"], "ZSW-OCR-001")
            self.assertEqual(row["severity"], "error")
            self.assertEqual(row["area"], "ocr")
            self.assertEqual(row["operation"], expected_op)

        # apply_run_events_to_stats must not double-count in_stats=True errors.
        zsync.apply_run_events_to_stats(stats)
        self.assertEqual(stats["errors"], expected_count)
        self.assertEqual(stats["coded_errors"], 0)
        self.assertEqual(stats["event_counts"].get("ZSW-OCR-001"), expected_count)

        outcome = zsync.derive_sync_outcome(stats)
        self.assertEqual(outcome.terminal_state, "failed")
        self.assertEqual(outcome.exit_code, 1)
        self.assertEqual(outcome.notification_urgency, "critical")
        self.assertEqual(outcome.error_message, stats["last_error"])
        self.assertTrue(zsync.has_noteworthy_sync_activity(stats, outcome))

    def test_lsjson_failures_propagate_to_global_errors_and_events(self):
        cases = [
            ("subprocess_error", lambda cmd, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 60))),
            ("nonzero_rc", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="quota exceeded")),
            ("invalid_json", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="{bad json", stderr="")),
        ]
        for label, fake_run in cases:
            with self.subTest(case=label):
                zsync.RUN.reset()
                event_path = Path(zsync.events_file_path())
                if event_path.exists():
                    event_path.unlink()
                stats = {}
                with self.assertLogs(level="ERROR"):
                    res = zsync.sync_drive_no_ocr_shortcut_folder(
                        str(self.root),
                        [{"attachment_key": "A1", "filename": "a.pdf"}],
                        self.attachments,
                        self.parents,
                        self.cols,
                        self.drive_paths,
                        stats,
                        **self._common_kwargs(fake_run),
                    )
                self.assertFalse(res["skipped"])
                self.assertIn("error", res)
                self._assert_error_propagated(stats, 1, "lsjson")

    def test_deletefile_failures_propagate_in_both_empty_and_obsolete_paths(self):
        existing_payload = json.dumps([
            {"Name": "old.pdf", "IsDir": False, "ID": "target_old\tshort_old"},
        ])

        def fake_run(cmd, **kwargs):
            op = cmd[1]
            if op == "lsjson":
                return subprocess.CompletedProcess(cmd, 0, stdout=existing_payload, stderr="")
            if op == "purge":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="purge unsupported")
            if op == "delete":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="batch delete failed")
            if op == "deletefile":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="permission denied")
            if op == "backend":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise AssertionError(f"Unexpected command: {cmd}")

        # Case 1: not desired (cleanup path)
        stats_empty = {}
        with self.assertLogs(level="ERROR"):
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(self.root),
                [],
                self.attachments,
                self.parents,
                self.cols,
                self.drive_paths,
                stats_empty,
                **self._common_kwargs(fake_run),
            )
        self._assert_error_propagated(stats_empty, 1, "deletefile")

        # Case 2: obsolete shortcut removal when desired is non-empty
        zsync.RUN.reset()
        Path(zsync.events_file_path()).unlink()
        stats_obsolete = {}
        with self.assertLogs(level="ERROR"):
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(self.root),
                [{"attachment_key": "A1", "filename": "a.pdf"}],
                self.attachments,
                self.parents,
                self.cols,
                self.drive_paths,
                stats_obsolete,
                **self._common_kwargs(fake_run),
            )
        self._assert_error_propagated(stats_obsolete, 1, "deletefile")

    def test_rmdir_failures_propagate_for_nonzero_and_exception(self):
        def run_nonzero(cmd, **kwargs):
            if cmd[1] == "lsjson":
                return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
            if cmd[1] == "rmdir":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="backend error")
            raise AssertionError(f"Unexpected command: {cmd}")

        def run_exc(cmd, **kwargs):
            if cmd[1] == "lsjson":
                return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
            if cmd[1] == "rmdir":
                raise OSError("rclone exec failed")
            raise AssertionError(f"Unexpected command: {cmd}")

        for label, fake_run in (("nonzero_rc", run_nonzero), ("exception", run_exc)):
            with self.subTest(case=label):
                zsync.RUN.reset()
                event_path = Path(zsync.events_file_path())
                if event_path.exists():
                    event_path.unlink()
                stats = {}
                with self.assertLogs(level="ERROR"):
                    zsync.sync_drive_no_ocr_shortcut_folder(
                        str(self.root),
                        [],
                        self.attachments,
                        self.parents,
                        self.cols,
                        self.drive_paths,
                        stats,
                        **self._common_kwargs(fake_run),
                    )
                self._assert_error_propagated(stats, 1, "rmdir")

    def test_mkdir_failures_propagate_for_nonzero_and_exception(self):
        def run_nonzero(cmd, **kwargs):
            if cmd[1] == "lsjson":
                return subprocess.CompletedProcess(cmd, 3, stdout="", stderr="ERROR : directory not found")
            if cmd[1] == "mkdir":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="forbidden")
            raise AssertionError(f"Unexpected command: {cmd}")

        def run_exc(cmd, **kwargs):
            if cmd[1] == "lsjson":
                return subprocess.CompletedProcess(cmd, 3, stdout="", stderr="ERROR : directory not found")
            if cmd[1] == "mkdir":
                raise subprocess.TimeoutExpired(cmd, 60)
            raise AssertionError(f"Unexpected command: {cmd}")

        for label, fake_run in (("nonzero_rc", run_nonzero), ("exception", run_exc)):
            with self.subTest(case=label):
                zsync.RUN.reset()
                event_path = Path(zsync.events_file_path())
                if event_path.exists():
                    event_path.unlink()
                stats = {}
                with self.assertLogs(level="ERROR"):
                    res = zsync.sync_drive_no_ocr_shortcut_folder(
                        str(self.root),
                        [{"attachment_key": "A1", "filename": "a.pdf"}],
                        self.attachments,
                        self.parents,
                        self.cols,
                        self.drive_paths,
                        stats,
                        **self._common_kwargs(fake_run),
                    )
                self.assertIn("error", res)
                self._assert_error_propagated(stats, 1, "mkdir")

    def test_backend_shortcut_failures_propagate_without_double_counting(self):
        def fake_run(cmd, **kwargs):
            if cmd[1] == "lsjson":
                return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
            if cmd[1] == "backend" and cmd[2] == "shortcut":
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="rateLimitExceeded")
            raise AssertionError(f"Unexpected command: {cmd}")

        stats = {}
        with self.assertLogs(level="ERROR"):
            zsync.sync_drive_no_ocr_shortcut_folder(
                str(self.root),
                [
                    {"attachment_key": "A1", "filename": "a.pdf"},
                    {"attachment_key": "B1", "filename": "b.pdf"},
                ],
                self.attachments,
                self.parents,
                self.cols,
                self.drive_paths,
                stats,
                **self._common_kwargs(fake_run),
            )
        self._assert_error_propagated(stats, 2, "shortcut")

    def test_expected_skips_and_directory_not_found_do_not_record_errors(self):
        # 1) missing_rclone
        stats_missing = {}
        r_missing = zsync.sync_drive_no_ocr_shortcut_folder(
            str(self.root),
            [],
            self.attachments,
            self.parents,
            self.cols,
            self.drive_paths,
            stats_missing,
            rclone_bin=None,
            remote_override="Google Drive:zoterodb",
            mounts_text=self.mounts,
        )
        self.assertEqual(r_missing, {"skipped": True, "reason": "missing_rclone"})
        self.assertEqual(stats_missing.get("errors", 0), 0)
        self.assertEqual(stats_missing["no_ocr_shortcuts_errors"], 0)
        self.assertEqual(zsync.RUN.counts, {})

        # 2) lsjson directory not found with no desired shortcuts
        def run_not_found(cmd, **kwargs):
            if cmd[1] == "lsjson":
                return subprocess.CompletedProcess(cmd, 3, stdout="", stderr="ERROR : directory not found")
            raise AssertionError(f"Unexpected command: {cmd}")

        stats_not_found = {}
        r_nf = zsync.sync_drive_no_ocr_shortcut_folder(
            str(self.root),
            [],
            self.attachments,
            self.parents,
            self.cols,
            self.drive_paths,
            stats_not_found,
            **self._common_kwargs(run_not_found),
        )
        self.assertEqual(r_nf, {"skipped": False, "folder_removed": False, "created": 0, "removed": 0})
        self.assertEqual(stats_not_found.get("errors", 0), 0)
        self.assertEqual(stats_not_found["no_ocr_shortcuts_errors"], 0)
        self.assertEqual(zsync.RUN.counts, {})

    def test_run_sync_mode_publishes_ocr_shortcuts_phase_before_sync(self):
        from contextlib import ExitStack

        storage_dir = Path(self.tmp.name) / "storage"
        quarantine_dir = Path(self.tmp.name) / "quarantine"
        storage_dir.mkdir()
        quarantine_dir.mkdir()

        events_order: list[str] = []
        published: list[dict] = []

        def capture_publish(
            stats,
            state,
            stage,
            completed_at=None,
            *,
            phase=None,
            phase_progress=None,
            stage_key=None,
            stage_params=None,
        ):
            snap = zsync.build_sync_status_snapshot(
                stats,
                state,
                stage,
                completed_at,
                phase=phase,
                phase_progress=phase_progress,
                stage_key=stage_key,
                stage_params=stage_params,
            )
            published.append(snap)
            if phase == "ocr_shortcuts":
                events_order.append("publish:ocr_shortcuts")

        def fake_shortcut_sync(*args, **kwargs):
            events_order.append("call:sync_drive_no_ocr_shortcut_folder")
            return {"skipped": True, "reason": "not_rclone_mount"}

        class _FakeZot:
            pass

        patches = [
            mock.patch.object(zsync, "TARGET_FOLDER", str(self.root)),
            mock.patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
            mock.patch.object(zsync, "QUARANTINE_DIR", str(quarantine_dir)),
            mock.patch.object(zsync, "HASH_CACHE", {}),
            mock.patch.object(zsync, "ensure_single_instance"),
            mock.patch.object(zsync, "purge_quarantine"),
            mock.patch.object(zsync, "purge_old_logs"),
            mock.patch.object(zsync, "preflight_checks", return_value=[]),
            mock.patch.object(zsync, "publish_sync_status", side_effect=capture_publish),
            mock.patch.object(zsync, "preprocess_drive_duplicate_folders"),
            mock.patch.object(zsync, "check_environment_requirements"),
            mock.patch.object(zsync, "connect_zotero_client", return_value=_FakeZot()),
            mock.patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})),
            mock.patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
            mock.patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
            mock.patch.object(zsync, "collect_all_bibliographic_items", return_value=[]),
            mock.patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
            mock.patch.object(zsync, "fetch_zotero_collections", return_value=[]),
            mock.patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
            mock.patch.object(zsync, "ensure_drive_content_collections", return_value=False),
            mock.patch.object(zsync, "ensure_unified_vault_collection_directories"),
            mock.patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
            mock.patch.object(zsync, "reconcile_drive_collection_paths"),
            mock.patch.object(zsync, "probe_pdf_content_read", return_value=True),
            mock.patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
            mock.patch.object(zsync, "clear_stale_review_duplicate_tags"),
            mock.patch.object(zsync, "materialize_zotero_attachments_to_drive"),
            mock.patch.object(zsync, "prune_superseded_collections", return_value=False),
            mock.patch.object(zsync, "web_cache_enabled", return_value=False),
            mock.patch.object(zsync, "write_folder_ledger_if_clean"),
            mock.patch.object(zsync, "write_synced_pdf_ledger_if_clean"),
            mock.patch.object(zsync, "sync_no_ocr_tags", return_value=[]),
            mock.patch.object(zsync.shutil, "which", return_value="/usr/bin/pdftotext"),
            mock.patch.object(
                zsync,
                "sync_drive_no_ocr_shortcut_folder",
                side_effect=fake_shortcut_sync,
            ),
            mock.patch.object(zsync, "update_pending_import_queue_files"),
        ]
        with ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            zsync.run_sync_mode(
                notification_policy={
                    "announce_start": False,
                    "progress": False,
                    "completion": False,
                }
            )

        self.assertEqual(
            events_order,
            ["publish:ocr_shortcuts", "call:sync_drive_no_ocr_shortcut_folder"],
        )
        ocr_snap = next(s for s in published if s.get("phase") == "ocr_shortcuts")
        self.assertEqual(ocr_snap["state"], "running")
        self.assertEqual(ocr_snap["phaseProgress"]["mode"], "indeterminate")
        self.assertTrue(ocr_snap["phaseProgress"]["label"])
        self.assertTrue(ocr_snap["stage"])


if __name__ == "__main__":
    unittest.main()
