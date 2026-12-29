import importlib
import os
import tempfile
import unittest
from pathlib import Path


_TEMP_DIR = tempfile.TemporaryDirectory()
_TARGET_DIR = Path(_TEMP_DIR.name) / "zoterodb"
_TARGET_DIR.mkdir()
_ENV_FILE = Path(_TEMP_DIR.name) / "zotero_sync.env"
_ENV_FILE.write_text(
    "ZOTERO_LIBRARY_ID=1\n"
    "ZOTERO_LIBRARY_TYPE=user\n"
    "ZOTERO_API_KEY=dummy\n"
    f"ZOTERO_SYNC_TARGET_FOLDER={_TARGET_DIR}\n",
    encoding="utf-8",
)
os.environ["ZOTERO_ENV_FILE"] = str(_ENV_FILE)

zsync = importlib.import_module("zotero_sync_webdav")


class UnifiedVaultTopologyTests(unittest.TestCase):
    def test_unified_vault_root_uses_configured_drive_target(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            drive_root = Path(temp_dir) / "drive" / "zoterodb"
            original_target = zsync.TARGET_FOLDER
            zsync.TARGET_FOLDER = str(drive_root)
            try:
                self.assertEqual(zsync.resolve_unified_vault_root(), drive_root.resolve())
            finally:
                zsync.TARGET_FOLDER = original_target

    def test_unified_vault_root_rejects_empty_or_whitespace_target(self):
        original_target = zsync.TARGET_FOLDER
        try:
            for empty_value in ("", "   ", "\t\n"):
                zsync.TARGET_FOLDER = empty_value
                with self.assertRaises(ValueError):
                    zsync.resolve_unified_vault_root()
        finally:
            zsync.TARGET_FOLDER = original_target

    def test_obsidian_mirror_fails_clearly_when_target_folder_is_unset(self):
        import argparse
        from unittest import mock

        args = argparse.Namespace(dry_run=True, apply=False)
        original_target = zsync.TARGET_FOLDER
        try:
            for empty_value in ("", "   "):
                zsync.TARGET_FOLDER = empty_value
                with mock.patch.object(zsync, "connect_zotero_client", return_value=object()), \
                        mock.patch.object(zsync, "mirror_zotero_collections_to_obsidian") as mirror:
                    with self.assertRaises(SystemExit) as cm:
                        zsync.run_obsidian_mirror_mode(args)
                self.assertNotEqual(cm.exception.code, 0)
                mirror.assert_not_called()
        finally:
            zsync.TARGET_FOLDER = original_target

    def test_deb_obsidian_resolver_keeps_its_app_path_default(self):
        kind, app_dir = zsync.resolve_obsidian_app_dir("deb", None)
        self.assertEqual(kind, "deb")
        self.assertEqual(app_dir, zsync.DEFAULT_OBSIDIAN_DEB_APP_DIR)

    def test_registry_preserves_existing_vaults_when_adding_unified_root(self):
        existing = {"IMAGES": {"path": "/srv/images", "ts": 1}}
        with tempfile.TemporaryDirectory() as temp_dir:
            vault_root = Path(temp_dir) / "zoterodb"
            merged, added = zsync.ensure_unified_vault_registry_entry(existing, vault_root)

            self.assertTrue(added)
            self.assertEqual(existing, {"IMAGES": {"path": "/srv/images", "ts": 1}})
            self.assertEqual(merged["IMAGES"], existing["IMAGES"])
            self.assertIn(str(vault_root.resolve()), [entry["path"] for entry in merged.values()])

            unchanged, added_again = zsync.ensure_unified_vault_registry_entry(merged, vault_root)
            self.assertFalse(added_again)
            self.assertEqual(unchanged, merged)

    def test_setup_mode_applies_bundle_then_mirrors_unified_root(self):
        import argparse
        import json
        from unittest import mock

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            app_dir = base / "app"
            vault_root = base / "zoterodb"
            other_vault = base / "other"
            for path in (app_dir, vault_root / ".obsidian", other_vault / ".obsidian"):
                path.mkdir(parents=True)
            (app_dir / "obsidian.json").write_text(
                json.dumps({"vaults": {"OTHER": {"path": str(other_vault)}}}),
                encoding="utf-8",
            )
            bundle = base / "bundle"
            (bundle / "app").mkdir(parents=True)
            (bundle / "vaults" / "OTHER" / ".obsidian").mkdir(parents=True)
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps({"vaults": {"OTHER": {"path": str(other_vault)}}}),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                target="deb", app_dir=str(app_dir), bundle=str(bundle), map=None,
                create_missing_vaults=False, dry_run=False, apply=True,
            )
            original_target = zsync.TARGET_FOLDER
            zsync.TARGET_FOLDER = str(vault_root)
            try:
                with mock.patch.object(zsync, "load_config") as load_config, \
                        mock.patch.object(zsync, "connect_zotero_client", return_value=object()), \
                        mock.patch.object(zsync, "mirror_zotero_collections_to_obsidian") as mirror:
                    zsync.run_obsidian_setup_mode(args)
            finally:
                zsync.TARGET_FOLDER = original_target

            load_config.assert_called_once()
            self.assertEqual(mirror.call_args.args[1], vault_root.resolve())
            self.assertTrue(mirror.call_args.args[2])
            registered = json.loads((app_dir / "obsidian.json").read_text(encoding="utf-8"))["vaults"]
            paths = {entry["path"] for entry in registered.values()}
            self.assertEqual(paths, {str(other_vault), str(vault_root.resolve())})

    def test_setup_skip_mirror_never_contacts_zotero(self):
        import argparse
        from unittest import mock

        args = argparse.Namespace(
            target="deb", app_dir=None, bundle="b", map=None,
            create_missing_vaults=False, dry_run=True, apply=False, skip_mirror=True,
        )
        with mock.patch.object(zsync, "load_config"), \
                mock.patch.object(zsync, "run_obsidian_apply_mode") as apply_mode, \
                mock.patch.object(zsync, "connect_zotero_client") as connect:
            zsync.run_obsidian_setup_mode(args)
        apply_mode.assert_called_once()
        connect.assert_not_called()

    def test_transport_logging_is_quiet_unless_explicitly_enabled(self):
        import logging
        from unittest import mock

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ZOTERO_HTTP_DEBUG", None)
            zsync.configure_transport_logging()
            self.assertEqual(logging.getLogger("httpcore").level, logging.WARNING)
            self.assertEqual(logging.getLogger("httpx").level, logging.WARNING)

            os.environ["ZOTERO_HTTP_DEBUG"] = "1"
            zsync.configure_transport_logging()
            self.assertEqual(logging.getLogger("httpcore").level, logging.DEBUG)

        zsync.configure_transport_logging()

    def test_collection_directories_are_created_once_in_unified_root(self):
        collections = [
            {"key": "ROOT", "data": {"name": "Curso"}},
            {"key": "CHILD", "data": {"name": "Leituras", "parentCollection": "ROOT"}},
        ]
        collection_by_key, _, _ = zsync.build_collection_path_model(collections)
        stats = {}
        with tempfile.TemporaryDirectory() as temp_dir:
            vault_root = Path(temp_dir) / "zoterodb"
            zsync.ensure_unified_vault_collection_directories(collection_by_key, vault_root, stats)
            self.assertTrue((vault_root / "Curso").is_dir())
            self.assertTrue((vault_root / "Curso" / "Leituras").is_dir())
            self.assertEqual(stats["created_unified_vault_collection_dirs"], 2)

            zsync.ensure_unified_vault_collection_directories(collection_by_key, vault_root, stats)
            self.assertEqual(stats["created_unified_vault_collection_dirs"], 2)


class ObsidianBundleSecurityTests(unittest.TestCase):
    def test_validate_obsidian_vault_id_accepts_valid_and_rejects_unsafe_ids(self):
        for valid in ("a1b2c3d4e5f60789", "VAULT_1", "my-vault-01", "OTHER"):
            self.assertEqual(zsync.validate_obsidian_vault_id(valid), valid)

        for invalid in (
            "",
            ".",
            "..",
            "../outside",
            "../../outside_src",
            "a/b",
            "a\\b",
            "/tmp/abs",
            "C:vault",
            "C:\\vault",
            "valid\n",
            "has space",
        ):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {invalid!r}"):
                zsync.validate_obsidian_vault_id(invalid)

    def test_match_path_prefix_and_resolve_reject_parent_traversal(self):
        pairs = [("/expected_old", "/allowed/root")]
        self.assertEqual(
            zsync._match_path_prefix("/expected_old/sub/vault", pairs),
            ("/allowed/root/sub/vault", "/allowed/root"),
        )
        for bad_path in (
            "/expected_old/../escape",
            "/expected_old/sub/../../escape",
            "C:\\expected_old\\..\\escape",
            "/other/../escape",
            "/expected_old/vault\x00bad",
        ):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_path!r}"):
                zsync._match_path_prefix(bad_path, pairs)
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_path!r}"):
                zsync.resolve_target_vault_path_with_root(bad_path, "deb", pairs)
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_path!r}"):
                zsync.resolve_target_vault_path_with_root(bad_path, "windows", pairs)

        with self.assertRaises(ValueError):
            zsync._match_path_prefix("/expected_old/vault", [("/expected_old", "/allowed/../escape")])

    def test_obsidian_export_rejects_traversed_and_absolute_vault_ids(self):
        import argparse
        import json

        for bad_id in ("../../outside_export", "/tmp/abs_vault_id"):
            with tempfile.TemporaryDirectory() as temp_dir:
                base = Path(temp_dir)
                app_dir = base / "app"
                vault_dir = base / "vault"
                out_dir = base / "nested" / "out"
                (vault_dir / ".obsidian").mkdir(parents=True)
                (vault_dir / ".obsidian" / "app.json").write_text("{}", encoding="utf-8")
                app_dir.mkdir(parents=True)
                (app_dir / "obsidian.json").write_text(
                    json.dumps({"vaults": {bad_id: {"path": str(vault_dir), "ts": 1700000000000}}}),
                    encoding="utf-8",
                )
                args = argparse.Namespace(
                    source="deb",
                    app_dir=str(app_dir),
                    out=str(out_dir),
                    force=True,
                    dry_run=False,
                )
                with self.assertRaises(SystemExit) as cm:
                    zsync.run_obsidian_export_mode(args)
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse((base / "outside_export").exists())
                self.assertFalse(out_dir.exists())

    def test_obsidian_apply_rejects_traversed_and_absolute_vault_ids(self):
        import argparse
        import json

        for bad_id in ("../../outside_src", "/tmp/abs_vault_id"):
            with tempfile.TemporaryDirectory() as temp_dir:
                base = Path(temp_dir)
                app_dir = base / "app"
                allowed_root = base / "allowed"
                vault_dir = allowed_root / "v1"
                bundle = base / "nested" / "bundle"
                outside_src = base / "outside_src" / ".obsidian"
                for d in (app_dir, vault_dir, bundle / "app", outside_src):
                    d.mkdir(parents=True)
                (outside_src / "canary.txt").write_text("pwned", encoding="utf-8")
                (bundle / "app" / "obsidian.json").write_text(
                    json.dumps(
                        {"vaults": {bad_id: {"path": "/expected_old/v1", "ts": 1700000000000}}}
                    ),
                    encoding="utf-8",
                )
                args = argparse.Namespace(
                    target="deb",
                    app_dir=str(app_dir),
                    bundle=str(bundle),
                    map=[f"/expected_old={allowed_root}"],
                    create_missing_vaults=False,
                    dry_run=False,
                )
                with self.assertRaises(SystemExit) as cm:
                    zsync.run_obsidian_apply_mode(args)
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse((vault_dir / ".obsidian" / "canary.txt").exists())

    def test_obsidian_apply_rejects_unmapped_target_path(self):
        import argparse
        import json

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            app_dir = base / "app"
            allowed_root = base / "allowed"
            arbitrary_target = base / "arbitrary_target"
            bundle = base / "bundle"
            for d in (
                app_dir,
                allowed_root,
                arbitrary_target,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "canary.txt").write_text(
                "should-not-write", encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": str(arbitrary_target),
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                target="deb",
                app_dir=str(app_dir),
                bundle=str(bundle),
                map=[f"/expected_old={allowed_root}"],
                create_missing_vaults=False,
                dry_run=False,
            )
            with self.assertRaises(SystemExit) as cm:
                zsync.run_obsidian_apply_mode(args)
            self.assertNotEqual(cm.exception.code, 0)
            self.assertFalse((arbitrary_target / ".obsidian" / "canary.txt").exists())

            # Also rejected when --map is omitted and target is not unified root or existing vault.
            args_no_map = argparse.Namespace(
                target="deb",
                app_dir=str(app_dir),
                bundle=str(bundle),
                map=None,
                create_missing_vaults=False,
                dry_run=False,
            )
            with self.assertRaises(SystemExit) as cm_no_map:
                zsync.run_obsidian_apply_mode(args_no_map)
            self.assertNotEqual(cm_no_map.exception.code, 0)
            self.assertFalse((arbitrary_target / ".obsidian" / "canary.txt").exists())

    def test_obsidian_apply_rejects_parent_traversal_after_map_prefix(self):
        import argparse
        import json

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            app_dir = base / "app"
            allowed_root = base / "allowed"
            escaped_target = base / "escaped"
            bundle = base / "bundle"
            for d in (
                app_dir,
                allowed_root,
                escaped_target,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "canary.txt").write_text(
                "escaped", encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": "/expected_old/../escaped",
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                target="deb",
                app_dir=str(app_dir),
                bundle=str(bundle),
                map=[f"/expected_old={allowed_root}"],
                create_missing_vaults=False,
                dry_run=False,
            )
            with self.assertRaises(SystemExit) as cm:
                zsync.run_obsidian_apply_mode(args)
            self.assertNotEqual(cm.exception.code, 0)
            self.assertFalse((escaped_target / ".obsidian" / "canary.txt").exists())

    def test_obsidian_apply_rejects_symlink_escaping_mapped_root_and_bundle_symlinks(self):
        import argparse
        import json

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            app_dir = base / "app"
            allowed_root = base / "allowed"
            outside_target = base / "outside"
            bundle = base / "bundle"
            for d in (
                app_dir,
                allowed_root,
                outside_target,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (allowed_root / "linked_vault").symlink_to(outside_target)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "canary.txt").write_text(
                "escaped", encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": "/expected_old/linked_vault",
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                target="deb",
                app_dir=str(app_dir),
                bundle=str(bundle),
                map=[f"/expected_old={allowed_root}"],
                create_missing_vaults=False,
                dry_run=False,
            )
            with self.assertRaises(SystemExit) as cm:
                zsync.run_obsidian_apply_mode(args)
            self.assertNotEqual(cm.exception.code, 0)
            self.assertFalse((outside_target / ".obsidian" / "canary.txt").exists())

        # Symlink inside bundle .obsidian must be rejected by copy_tree_checked.
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            secret = base / "secret.txt"
            secret.write_text("top-secret", encoding="utf-8")
            src = base / "src_obsidian"
            dst = base / "dst_obsidian"
            src.mkdir()
            (src / "leak.txt").symlink_to(secret)
            with self.assertRaises(SystemExit) as cm:
                zsync.copy_tree_checked(src, dst, dry_run=False)
            self.assertNotEqual(cm.exception.code, 0)
            self.assertFalse((dst / "leak.txt").exists())

    def test_copy_file_checked_rejects_symlinks_non_files_and_out_of_root_paths(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            src_root = base / "src"
            dst_root = base / "dst"
            outside = base / "outside"
            src_root.mkdir()
            dst_root.mkdir()
            outside.mkdir()

            outside_secret = outside / "secret.json"
            outside_secret.write_text('{"secret": true}\n', encoding="utf-8")
            outside_write = outside / "never_created.json"

            # Regular file inside src_root
            normal_src = src_root / "normal.json"
            normal_src.write_text('{"ok": true}\n', encoding="utf-8")

            # Live source symlink
            live_src_link = src_root / "live_link.json"
            live_src_link.symlink_to(outside_secret)
            for dry_run in (False, True):
                with self.assertRaises(SystemExit) as cm:
                    zsync.copy_file_checked(
                        live_src_link,
                        dst_root / "live_link.json",
                        dry_run=dry_run,
                        allowed_src_root=src_root,
                        allowed_dst_root=dst_root,
                    )
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse((dst_root / "live_link.json").exists())

            # Dangling source symlink
            dangling_src_link = src_root / "dangling_src.json"
            dangling_src_link.symlink_to(outside / "missing.json")
            for dry_run in (False, True):
                with self.assertRaises(SystemExit) as cm:
                    zsync.copy_file_checked(
                        dangling_src_link,
                        dst_root / "dangling_src.json",
                        dry_run=dry_run,
                        allowed_src_root=src_root,
                        allowed_dst_root=dst_root,
                    )
                self.assertNotEqual(cm.exception.code, 0)

            # Dangling destination symlink
            dangling_dst_link = dst_root / "dangling_dst.json"
            dangling_dst_link.symlink_to(outside_write)
            for dry_run in (False, True):
                with self.assertRaises(SystemExit) as cm:
                    zsync.copy_file_checked(
                        normal_src,
                        dangling_dst_link,
                        dry_run=dry_run,
                        allowed_src_root=src_root,
                        allowed_dst_root=dst_root,
                    )
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse(outside_write.exists())

            # Symlinked parent directory on source and destination
            linked_src_dir = src_root / "linked_sub"
            linked_src_dir.symlink_to(outside)
            linked_dst_dir = dst_root / "linked_out"
            linked_dst_dir.symlink_to(outside)
            for dry_run in (False, True):
                with self.assertRaises(SystemExit) as cm:
                    zsync.copy_file_checked(
                        linked_src_dir / "secret.json",
                        dst_root / "from_linked_parent.json",
                        dry_run=dry_run,
                        allowed_src_root=src_root,
                        allowed_dst_root=dst_root,
                    )
                self.assertNotEqual(cm.exception.code, 0)
                with self.assertRaises(SystemExit) as cm:
                    zsync.copy_file_checked(
                        normal_src,
                        linked_dst_dir / "nested" / "escaped.json",
                        dry_run=dry_run,
                        allowed_src_root=src_root,
                        allowed_dst_root=dst_root,
                    )
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse((outside / "nested").exists())

            # Non-regular file source (directory)
            dir_as_json = src_root / "dir.json"
            dir_as_json.mkdir()
            with self.assertRaises(SystemExit) as cm:
                zsync.copy_file_checked(
                    dir_as_json,
                    dst_root / "dir.json",
                    dry_run=False,
                    allowed_src_root=src_root,
                    allowed_dst_root=dst_root,
                )
            self.assertNotEqual(cm.exception.code, 0)

            # Out-of-root source and destination without symlinks
            with self.assertRaises(SystemExit) as cm:
                zsync.copy_file_checked(
                    outside_secret,
                    dst_root / "secret.json",
                    dry_run=False,
                    allowed_src_root=src_root,
                    allowed_dst_root=dst_root,
                )
            self.assertNotEqual(cm.exception.code, 0)
            with self.assertRaises(SystemExit) as cm:
                zsync.copy_file_checked(
                    normal_src,
                    outside / "escaped.json",
                    dry_run=False,
                    allowed_src_root=src_root,
                    allowed_dst_root=dst_root,
                )
            self.assertNotEqual(cm.exception.code, 0)
            self.assertFalse((outside / "escaped.json").exists())

            # Valid regular file inside allowed roots succeeds
            zsync.copy_file_checked(
                normal_src,
                dst_root / "normal.json",
                dry_run=False,
                allowed_src_root=src_root,
                allowed_dst_root=dst_root,
            )
            self.assertEqual(
                (dst_root / "normal.json").read_text(encoding="utf-8"),
                '{"ok": true}\n',
            )

    def test_backup_existing_path_rejects_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            dangling = base / "dangling.json"
            dangling.symlink_to(base / "does_not_exist.json")
            for dry_run in (False, True):
                with self.assertRaises(SystemExit) as cm:
                    zsync.backup_existing_path(dangling, dry_run=dry_run)
                self.assertNotEqual(cm.exception.code, 0)
            self.assertTrue(dangling.is_symlink())

            regular = base / "regular.json"
            regular.write_text('{"a": 1}\n', encoding="utf-8")
            backup = zsync.backup_existing_path(regular, dry_run=False)
            self.assertIsNotNone(backup)
            self.assertTrue(backup.is_file())
            self.assertFalse(regular.exists())

    def test_obsidian_apply_rejects_app_json_source_and_dangling_dst_symlinks(self):
        import argparse
        import json

        # 1. Source symlink in bundle/app/*.json must be rejected (real and dry-run).
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            outside_canary = base / "outside_canary.json"
            outside_canary.write_text('{"marker": "INERT_CANARY_MARKER"}\n', encoding="utf-8")
            target_app = base / "target_app"
            bundle = base / "bundle"
            (bundle / "app").mkdir(parents=True)
            (bundle / "vaults").mkdir(parents=True)
            target_app.mkdir(parents=True)
            (bundle / "app" / "obsidian.json").write_text(json.dumps({"vaults": {}}), encoding="utf-8")
            (bundle / "app" / "canary.json").symlink_to(outside_canary)

            for dry_run in (True, False):
                args = argparse.Namespace(
                    target="deb",
                    app_dir=str(target_app),
                    bundle=str(bundle),
                    map=[],
                    create_missing_vaults=False,
                    dry_run=dry_run,
                )
                with self.assertRaises(SystemExit) as cm:
                    zsync.run_obsidian_apply_mode(args)
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse((target_app / "canary.json").exists())

        # 2. Dangling destination symlink in target_app/*.json must be rejected and not create target.
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            outside_write_target = base / "outside_write_target.json"
            target_app = base / "target_app"
            bundle = base / "bundle"
            (bundle / "app").mkdir(parents=True)
            (bundle / "vaults").mkdir(parents=True)
            target_app.mkdir(parents=True)
            (bundle / "app" / "obsidian.json").write_text(json.dumps({"vaults": {}}), encoding="utf-8")
            (bundle / "app" / "dangling.json").write_text(
                '{"marker": "INERT_WRITE_MARKER"}\n', encoding="utf-8"
            )
            (target_app / "dangling.json").symlink_to(outside_write_target)

            for dry_run in (True, False):
                args = argparse.Namespace(
                    target="deb",
                    app_dir=str(target_app),
                    bundle=str(bundle),
                    map=[],
                    create_missing_vaults=False,
                    dry_run=dry_run,
                )
                with self.assertRaises(SystemExit) as cm:
                    zsync.run_obsidian_apply_mode(args)
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse(outside_write_target.exists())

        # 3. Symlinked app_bundle or target_app_dir must be rejected.
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            real_app = base / "real_app"
            real_app.mkdir()
            (real_app / "obsidian.json").write_text(json.dumps({"vaults": {}}), encoding="utf-8")
            bundle = base / "bundle"
            bundle.mkdir()
            (bundle / "app").symlink_to(real_app)
            target_app = base / "target_app"
            target_app.mkdir()

            args = argparse.Namespace(
                target="deb",
                app_dir=str(target_app),
                bundle=str(bundle),
                map=[],
                create_missing_vaults=False,
                dry_run=False,
            )
            with self.assertRaises(SystemExit) as cm:
                zsync.run_obsidian_apply_mode(args)
            self.assertNotEqual(cm.exception.code, 0)

            bundle2 = base / "bundle2"
            (bundle2 / "app").mkdir(parents=True)
            (bundle2 / "app" / "obsidian.json").write_text(json.dumps({"vaults": {}}), encoding="utf-8")
            linked_target_app = base / "linked_target_app"
            linked_target_app.symlink_to(target_app)
            args2 = argparse.Namespace(
                target="deb",
                app_dir=str(linked_target_app),
                bundle=str(bundle2),
                map=[],
                create_missing_vaults=False,
                dry_run=False,
            )
            with self.assertRaises(SystemExit) as cm:
                zsync.run_obsidian_apply_mode(args2)
            self.assertNotEqual(cm.exception.code, 0)

    def test_obsidian_export_rejects_app_json_symlinks_and_symlinked_dirs(self):
        import argparse
        import json

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            outside_canary = base / "outside_canary.json"
            outside_canary.write_text('{"marker": "INERT_CANARY_MARKER"}\n', encoding="utf-8")
            app_dir = base / "app"
            vault_dir = base / "vault"
            (vault_dir / ".obsidian").mkdir(parents=True)
            app_dir.mkdir(parents=True)
            (app_dir / "obsidian.json").write_text(
                json.dumps({"vaults": {"a1b2c3d4e5f60789": {"path": str(vault_dir)}}}),
                encoding="utf-8",
            )
            (app_dir / "extra.json").write_text('{"normal": true}\n', encoding="utf-8")
            (app_dir / "canary.json").symlink_to(outside_canary)

            out_dir = base / "bundle_out"
            for dry_run in (True, False):
                args = argparse.Namespace(
                    source="deb",
                    app_dir=str(app_dir),
                    out=str(out_dir),
                    force=True,
                    dry_run=dry_run,
                )
                with self.assertRaises(SystemExit) as cm:
                    zsync.run_obsidian_export_mode(args)
                self.assertNotEqual(cm.exception.code, 0)
                self.assertFalse((out_dir / "app" / "canary.json").exists())

            # Remove the symlink and verify normal export succeeds.
            (app_dir / "canary.json").unlink()
            args_ok = argparse.Namespace(
                source="deb",
                app_dir=str(app_dir),
                out=str(out_dir),
                force=True,
                dry_run=False,
            )
            zsync.run_obsidian_export_mode(args_ok)
            self.assertTrue((out_dir / "app" / "obsidian.json").is_file())
            self.assertEqual(
                (out_dir / "app" / "extra.json").read_text(encoding="utf-8"),
                '{"normal": true}\n',
            )

            # Symlinked app_dir must be rejected.
            linked_app_dir = base / "linked_app"
            linked_app_dir.symlink_to(app_dir)
            args_linked_src = argparse.Namespace(
                source="deb",
                app_dir=str(linked_app_dir),
                out=str(base / "bundle_out2"),
                force=True,
                dry_run=False,
            )
            with self.assertRaises(SystemExit) as cm:
                zsync.run_obsidian_export_mode(args_linked_src)
            self.assertNotEqual(cm.exception.code, 0)

            # Symlinked app_bundle (out/app) must be rejected.
            out_linked = base / "bundle_out_linked"
            out_linked.mkdir()
            (out_linked / "app").symlink_to(base / "outside_dir")
            args_linked_dst = argparse.Namespace(
                source="deb",
                app_dir=str(app_dir),
                out=str(out_linked),
                force=True,
                dry_run=True,
            )
            with self.assertRaises(SystemExit) as cm:
                zsync.run_obsidian_export_mode(args_linked_dst)
            self.assertNotEqual(cm.exception.code, 0)

    def test_obsidian_apply_allows_valid_mapped_vault(self):
        import argparse
        import json

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            app_dir = base / "app"
            allowed_root = base / "allowed"
            target_vault = allowed_root / "myvault"
            bundle = base / "bundle"
            for d in (
                app_dir,
                target_vault,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "app.json").write_text(
                '{"theme":"dark"}', encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": "/expected_old/myvault",
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                target="deb",
                app_dir=str(app_dir),
                bundle=str(bundle),
                map=[f"/expected_old={allowed_root}"],
                create_missing_vaults=False,
                dry_run=False,
            )
            zsync.run_obsidian_apply_mode(args)
            self.assertTrue((target_vault / ".obsidian" / "app.json").is_file())
            written = json.loads((app_dir / "obsidian.json").read_text(encoding="utf-8"))
            self.assertEqual(
                written["vaults"]["a1b2c3d4e5f60789"]["path"],
                str(target_vault),
            )

    def test_obsidian_apply_rejects_unmapped_cwd_target_when_target_folder_empty(self):
        import argparse
        import json
        from unittest import mock

        with tempfile.TemporaryDirectory() as temp_dir:
            work_root = Path(temp_dir) / "work_root"
            app_dir = work_root / "app"
            allowed_root = work_root / "allowed"
            unmapped_target = work_root / "unmapped_target"
            bundle = work_root / "bundle"
            for d in (
                app_dir,
                allowed_root,
                unmapped_target,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "marker.txt").write_text(
                "INERT_CANARY_MARKER", encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": str(unmapped_target),
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                target="deb",
                app_dir=str(app_dir),
                bundle=str(bundle),
                map=[f"/expected_old={allowed_root}"],
                create_missing_vaults=False,
                dry_run=False,
                apply=True,
            )
            original_cwd = os.getcwd()
            original_target = zsync.TARGET_FOLDER
            try:
                os.chdir(work_root)
                for empty_value in ("", "   "):
                    zsync.TARGET_FOLDER = empty_value
                    with mock.patch.object(zsync, "load_config"):
                        with self.assertRaises(SystemExit) as cm:
                            zsync.run_obsidian_apply_mode(args)
                    self.assertNotEqual(cm.exception.code, 0)
                    self.assertFalse((unmapped_target / ".obsidian" / "marker.txt").exists())
                    self.assertFalse((app_dir / "obsidian.json").exists())
            finally:
                os.chdir(original_cwd)
                zsync.TARGET_FOLDER = original_target

    def test_obsidian_apply_with_map_only_and_empty_target_does_not_register_cwd(self):
        import argparse
        import json
        from unittest import mock

        with tempfile.TemporaryDirectory() as temp_dir:
            work_root = Path(temp_dir) / "work_root"
            app_dir = work_root / "app"
            allowed_root = work_root / "allowed"
            target_vault = allowed_root / "myvault"
            bundle = work_root / "bundle"
            for d in (
                app_dir,
                target_vault,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "app.json").write_text(
                '{"theme":"dark"}', encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": "/expected_old/myvault",
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                target="deb",
                app_dir=str(app_dir),
                bundle=str(bundle),
                map=[f"/expected_old={allowed_root}"],
                create_missing_vaults=False,
                dry_run=False,
                apply=True,
            )
            original_cwd = os.getcwd()
            original_target = zsync.TARGET_FOLDER
            try:
                os.chdir(work_root)
                zsync.TARGET_FOLDER = ""
                with mock.patch.object(zsync, "load_config"):
                    zsync.run_obsidian_apply_mode(args)
            finally:
                os.chdir(original_cwd)
                zsync.TARGET_FOLDER = original_target

            self.assertTrue((target_vault / ".obsidian" / "app.json").is_file())
            written = json.loads((app_dir / "obsidian.json").read_text(encoding="utf-8"))
            registered_paths = {entry["path"] for entry in written["vaults"].values()}
            self.assertEqual(registered_paths, {str(target_vault)})
            self.assertNotIn(str(work_root.resolve()), registered_paths)

    def test_cli_obsidian_apply_rejects_unmapped_cwd_target_without_target_folder_env(self):
        import json
        import subprocess
        import sys

        script_path = Path(zsync.__file__).resolve()
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            fake_home = base / "home"
            work_root = base / "work_root"
            app_dir = work_root / "app"
            allowed_root = work_root / "allowed"
            unmapped_target = work_root / "unmapped_target"
            bundle = work_root / "bundle"
            for d in (
                fake_home,
                app_dir,
                allowed_root,
                unmapped_target,
                bundle / "app",
                bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian",
            ):
                d.mkdir(parents=True)
            (bundle / "vaults" / "a1b2c3d4e5f60789" / ".obsidian" / "marker.txt").write_text(
                "INERT_CANARY_MARKER", encoding="utf-8"
            )
            (bundle / "app" / "obsidian.json").write_text(
                json.dumps(
                    {
                        "vaults": {
                            "a1b2c3d4e5f60789": {
                                "path": str(unmapped_target),
                                "ts": 1700000000000,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.pop("ZOTERO_SYNC_TARGET_FOLDER", None)
            env.pop("ZOTERO_ENV_FILE", None)
            env.pop("ZOTERO_LANG", None)
            env["HOME"] = str(fake_home)

            result = subprocess.run(
                [
                    sys.executable,
                    str(script_path),
                    "obsidian-apply",
                    "--target",
                    "deb",
                    "--app-dir",
                    str(app_dir),
                    "--bundle",
                    str(bundle),
                    "--map",
                    f"/expected_old={allowed_root}",
                    "--apply",
                ],
                cwd=str(work_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("outside allowed roots", result.stderr)
            self.assertFalse((unmapped_target / ".obsidian" / "marker.txt").exists())
            self.assertFalse((app_dir / "obsidian.json").exists())


if __name__ == "__main__":
    unittest.main()
