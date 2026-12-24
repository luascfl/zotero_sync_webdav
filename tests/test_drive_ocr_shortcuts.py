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
            self.assertEqual(zsync.load_drive_ocr_shortcut_state(state_path), {})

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
            commands: list[list[str]] = []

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

            def fake_run(cmd, **kwargs):
                commands.append(list(cmd))
                op = cmd[1]
                if op == "lsjson":
                    self.assertEqual(cmd[-2], "--")
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(lsjson_payload), stderr=""
                    )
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
                    run_cmd=fake_run,
                    max_workers=1,
                )
            self.assertEqual(result["removed"], 1)
            delete_cmds = [c for c in commands if c[1] == "deletefile"]
            self.assertEqual(delete_cmds, [["/usr/bin/rclone", "deletefile", "--", "Google Drive:OCR/stale.pdf"]])
            rmdir_cmds = [c for c in commands if c[1] == "rmdir"]
            self.assertEqual(rmdir_cmds, [["/usr/bin/rclone", "rmdir", "--", "Google Drive:OCR"]])


if __name__ == "__main__":
    unittest.main()
