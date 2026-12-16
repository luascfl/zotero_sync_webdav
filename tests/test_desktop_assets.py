import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import zotero_sync_webdav as zsync


REPO_ROOT = Path(__file__).resolve().parent.parent


class DesktopRecognizerAssetsTests(unittest.TestCase):
    def test_prefers_plugin_bundled_with_source_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            shared = root / "shared"
            (source / "zotero_sync_recognizer").mkdir(parents=True)
            (shared / "zotero_sync_recognizer").mkdir(parents=True)

            resolved = zsync.resolve_desktop_recognizer_plugin_dir(source, shared)

        self.assertEqual(resolved, source / "zotero_sync_recognizer")

    def test_uses_shared_assets_when_script_is_installed_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "installed-bin"
            shared = root / "shared"
            source.mkdir()
            (shared / "zotero_sync_recognizer").mkdir(parents=True)

            resolved = zsync.resolve_desktop_recognizer_plugin_dir(source, shared)

        self.assertEqual(resolved, shared / "zotero_sync_recognizer")

    def test_resolves_local_binary_when_systemd_path_omits_zotero(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            local_binary = home / ".local" / "bin" / "zotero"
            local_binary.parent.mkdir(parents=True)
            local_binary.touch()

            resolved = zsync.resolve_zotero_desktop_binary(
                configured_binary=None,
                path_binary=None,
                home_dir=home,
            )

        self.assertEqual(resolved, str(local_binary))

    def test_prefers_explicit_desktop_binary(self):
        self.assertEqual(
            zsync.resolve_zotero_desktop_binary(
                configured_binary="/opt/zotero/zotero",
                path_binary="/usr/bin/zotero",
            ),
            "/opt/zotero/zotero",
        )

    def test_profile_root_is_available_to_plugin_installer(self):
        self.assertEqual(
            zsync.ZOTERO_PROFILE_ROOT,
            Path.home() / ".zotero" / "zotero",
        )

    def test_stages_import_file_on_local_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "mounted" / "source.pdf"
            source.parent.mkdir()
            source.write_bytes(b"pdf-content")

            staged = zsync.stage_file_for_desktop_import(
                str(source),
                staging_dir=root / "staging",
            )

            self.assertNotEqual(staged, source)
            self.assertEqual(staged.name, source.name)
            self.assertEqual(staged.read_bytes(), b"pdf-content")

    def test_build_desktop_recognizer_xpi_is_deterministic(self):
        plugin_dir = REPO_ROOT / "zotero_sync_recognizer"
        with mock.patch.object(zsync, "ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR", plugin_dir):
            first = zsync.build_desktop_recognizer_xpi()
            second = zsync.build_desktop_recognizer_xpi()

        self.assertEqual(first, second)

    def test_tracked_xpi_matches_builder_and_contains_only_expected_entries(self):
        plugin_dir = REPO_ROOT / "zotero_sync_recognizer"
        tracked_xpi = REPO_ROOT / "zotero-sync-recognizer.xpi"

        with mock.patch.object(zsync, "ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR", plugin_dir):
            expected_bytes = zsync.build_desktop_recognizer_xpi()

        tracked_bytes = tracked_xpi.read_bytes()
        self.assertEqual(tracked_bytes, expected_bytes)

        with zipfile.ZipFile(tracked_xpi, "r") as archive:
            self.assertEqual(archive.namelist(), ["manifest.json", "bootstrap.js"])
            for entry in ("manifest.json", "bootstrap.js"):
                self.assertEqual(
                    archive.read(entry),
                    (plugin_dir / entry).read_bytes(),
                )

    def test_tracked_xpi_sha256_matches_archive_digest(self):
        tracked_xpi = REPO_ROOT / "zotero-sync-recognizer.xpi"
        sha256_file = REPO_ROOT / "zotero-sync-recognizer.xpi.sha256"

        expected_digest = hashlib.sha256(tracked_xpi.read_bytes()).hexdigest()
        self.assertEqual(
            sha256_file.read_text(encoding="utf-8"),
            f"{expected_digest}  {tracked_xpi.name}\n",
        )

    def test_write_desktop_recognizer_xpi_writes_archive_and_checksum(self):
        plugin_dir = REPO_ROOT / "zotero_sync_recognizer"
        with tempfile.TemporaryDirectory() as tmp:
            target_xpi = Path(tmp) / "zotero-sync-recognizer.xpi"
            with mock.patch.object(zsync, "ZOTERO_DESKTOP_RECOGNIZER_PLUGIN_DIR", plugin_dir):
                expected_bytes = zsync.build_desktop_recognizer_xpi()
                xpi_path, sha256_path, digest = zsync.write_desktop_recognizer_xpi(target_xpi)

            self.assertEqual(xpi_path, target_xpi)
            self.assertEqual(sha256_path, Path(tmp) / "zotero-sync-recognizer.xpi.sha256")
            self.assertEqual(xpi_path.read_bytes(), expected_bytes)
            expected_digest = hashlib.sha256(expected_bytes).hexdigest()
            self.assertEqual(digest, expected_digest)
            self.assertEqual(
                sha256_path.read_text(encoding="utf-8"),
                f"{expected_digest}  zotero-sync-recognizer.xpi\n",
            )

    def test_cli_parser_accepts_build_xpi_subcommand(self):
        parser = zsync.build_cli_parser()
        args = parser.parse_args(["build-xpi"])
        self.assertEqual(args.command, "build-xpi")


if __name__ == "__main__":
    unittest.main()
