import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import zotero_sync_webdav as zsync


REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_BOOTSTRAP_PATH = REPO_ROOT / "zotero_sync_recognizer" / "bootstrap.js"
PACKAGED_XPI_PATH = REPO_ROOT / "zotero-sync-recognizer.xpi"

NODE_IMPORT_HARNESS = r"""
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const bootstrapPath = process.argv[1];
const homeDir = process.argv[2];
const payloadJson = process.argv[3];

function makeNsIFile(initialPath) {
	if (typeof initialPath !== "string" || !path.isAbsolute(initialPath)) {
		throw new Error("NS_ERROR_FILE_UNRECOGNIZED_PATH");
	}
	let currentPath = initialPath;
	return {
		get path() {
			return currentPath;
		},
		get leafName() {
			return path.basename(currentPath);
		},
		get parent() {
			const parentPath = path.dirname(currentPath);
			if (parentPath === currentPath) {
				return null;
			}
			return makeNsIFile(parentPath);
		},
		exists() {
			try {
				fs.statSync(currentPath);
				return true;
			} catch (_e) {
				return false;
			}
		},
		isSymlink() {
			try {
				return fs.lstatSync(currentPath).isSymbolicLink();
			} catch (_e) {
				return false;
			}
		},
		isFile() {
			try {
				return fs.statSync(currentPath).isFile();
			} catch (_e) {
				return false;
			}
		},
		isDirectory() {
			try {
				return fs.statSync(currentPath).isDirectory();
			} catch (_e) {
				return false;
			}
		},
		normalize() {
			currentPath = fs.realpathSync(currentPath);
		},
	};
}

const importCalls = [];
const loggedErrors = [];

const tokenDir = path.join(homeDir, ".config", "zotero_sync_webdav");
fs.mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
const testAuthToken = "a".repeat(64);
fs.writeFileSync(path.join(tokenDir, "plugin_auth_token"), testAuthToken + "\n", { mode: 0o600 });

const sandbox = {
	console,
	Map,
	Date,
	Number,
	Error,
	JSON,
	String,
	Array,
	Boolean,
	Uint8Array,
	Ci: { nsIFile: "nsIFile" },
	Services: {
		dirsvc: {
			get(key) {
				if (key === "Home") {
					return makeNsIFile(homeDir);
				}
				throw new Error("Unsupported dirsvc key: " + key);
			},
		},
	},
	IOUtils: {
		async readUTF8(filePath) {
			return fs.readFileSync(filePath, "utf8");
		},
		async read(filePath, options) {
			const maxBytes = options && options.maxBytes ? options.maxBytes : undefined;
			const fd = fs.openSync(filePath, "r");
			try {
				const stat = fs.fstatSync(fd);
				const length = maxBytes ? Math.min(maxBytes, stat.size) : stat.size;
				const buffer = Buffer.alloc(length);
				const bytesRead = fs.readSync(fd, buffer, 0, length, 0);
				return new Uint8Array(buffer.subarray(0, bytesRead));
			} finally {
				fs.closeSync(fd);
			}
		},
	},
	Zotero: {
		debug() {},
		logError(err) {
			loggedErrors.push(String(err && err.message ? err.message : err));
		},
		Libraries: { userLibraryID: 1 },
		Server: { Endpoints: {} },
		File: {
			pathToFile(filePath) {
				return makeNsIFile(filePath);
			},
			async getContentsAsync(filePath) {
				return fs.readFileSync(filePath, "utf8");
			},
		},
		Attachments: {
			async importFromFile(options) {
				importCalls.push(options);
				return {
					key: "ATTACH01",
					attachmentFilename: path.basename(options.file),
					getField(field) {
						return field === "title" ? path.basename(options.file) : "";
					},
				};
			},
		},
		RecognizeDocument: {
			canRecognize() {
				return false;
			},
		},
	},
};

vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });
sandbox.installEndpoints();

const ImportEndpoint = sandbox.Zotero.Server.Endpoints["/zoteroSyncRecognize/import"];
if (ImportEndpoint.prototype.init.length !== 1) {
	throw new Error(`Expected single-parameter async init contract, got arity ${ImportEndpoint.prototype.init.length}`);
}
const endpoint = new ImportEndpoint();
Promise.resolve(
	endpoint.init({
		method: "POST",
		headers: {
			host: "127.0.0.1:23119",
			"content-type": "application/json",
			"x-zotero-sync-token": testAuthToken,
		},
		data: payloadJson,
	})
).then(
	([status, contentType, body]) => {
		process.stdout.write(JSON.stringify({
			status,
			contentType,
			body: JSON.parse(body),
			importCalls,
			loggedErrors,
		}));
	},
	(err) => {
		console.error(err);
		process.exit(1);
	}
);
"""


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

    def test_resolve_zotero_desktop_binary_strips_whitespace_and_expands_tilde(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir(parents=True)
            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False):
                resolved = zsync.resolve_zotero_desktop_binary(
                    configured_binary="  ~/.local/bin/zotero  ",
                    path_binary="/usr/bin/zotero",
                )
            self.assertEqual(resolved, str(fake_home / ".local" / "bin" / "zotero"))

            resolved_with_home = zsync.resolve_zotero_desktop_binary(
                configured_binary="  ~/apps/zotero  ",
                path_binary=None,
                home_dir=fake_home,
            )
            self.assertEqual(resolved_with_home, str(fake_home / "apps" / "zotero"))

    def test_resolve_zotero_desktop_binary_ignores_blank_configured_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            local_binary = home / ".local" / "bin" / "zotero"
            local_binary.parent.mkdir(parents=True)
            local_binary.touch()

            self.assertEqual(
                zsync.resolve_zotero_desktop_binary(
                    configured_binary="   ",
                    path_binary="/usr/bin/zotero",
                    home_dir=home,
                ),
                "/usr/bin/zotero",
            )
            self.assertEqual(
                zsync.resolve_zotero_desktop_binary(
                    configured_binary="  \t ",
                    path_binary=None,
                    home_dir=home,
                ),
                str(local_binary),
            )

    def test_load_config_refreshes_zotero_desktop_binary_from_zotero_sync_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir(parents=True)
            config_env = fake_home / ".config" / "zotero_sync_webdav" / "zotero_sync.env"
            config_env.parent.mkdir(parents=True)
            config_env.write_text(
                "ZOTERO_LIBRARY_ID=123456\n"
                "ZOTERO_API_KEY=test-key\n"
                f'ZOTERO_SYNC_TARGET_FOLDER="{tmp}"\n'
                "ZOTERO_DESKTOP_BINARY=~/.local/bin/zotero-custom\n",
                encoding="utf-8",
            )

            orig_state = (
                zsync.LIBRARY_ID,
                zsync.LIBRARY_TYPE,
                zsync.API_KEY,
                zsync.TARGET_FOLDER_RAW,
                zsync.TARGET_FOLDER,
                zsync.LOCAL_COPY_DIR,
                zsync.ZOTERO_PROFILE_ROOT,
                zsync.ZOTERO_MOUNT_UNIT,
                zsync.ZOTERO_DESKTOP_BINARY,
                zsync._config_loaded,
            )
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("ZOTERO_", "ZSW_"))
            }
            clean_env["HOME"] = str(fake_home)
            try:
                zsync._config_loaded = False
                zsync.ZOTERO_DESKTOP_BINARY = ""
                with (
                    mock.patch.dict(os.environ, clean_env, clear=True),
                    mock.patch.object(zsync, "CONFIG_ENV_FILE", config_env),
                    mock.patch.object(zsync, "PROJECT_ENV_FILE", Path(tmp) / "missing.env"),
                    mock.patch.object(zsync.shutil, "which", return_value=None),
                ):
                    zsync.load_config()
                    self.assertEqual(
                        zsync.ZOTERO_DESKTOP_BINARY,
                        str(fake_home / ".local" / "bin" / "zotero-custom"),
                    )
            finally:
                (
                    zsync.LIBRARY_ID,
                    zsync.LIBRARY_TYPE,
                    zsync.API_KEY,
                    zsync.TARGET_FOLDER_RAW,
                    zsync.TARGET_FOLDER,
                    zsync.LOCAL_COPY_DIR,
                    zsync.ZOTERO_PROFILE_ROOT,
                    zsync.ZOTERO_MOUNT_UNIT,
                    zsync.ZOTERO_DESKTOP_BINARY,
                    zsync._config_loaded,
                ) = orig_state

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
            expected_entries = [
                "manifest.json",
                "bootstrap.js",
                "locales/en.json",
                "locales/pt-BR.json",
                "_locales/en/messages.json",
                "_locales/pt_BR/messages.json",
            ]
            self.assertEqual(archive.namelist(), expected_entries)
            for entry in expected_entries:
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

    def test_xpi_packages_only_manifest_and_bootstrap_without_install_rdf(self):
        repo_root = Path(__file__).resolve().parent.parent
        obsolete_manifest = repo_root / "zotero_sync_recognizer" / "install.rdf"
        self.assertFalse(obsolete_manifest.exists())

        payload = zsync.build_desktop_recognizer_xpi()
        with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
            self.assertEqual(
                archive.namelist(),
                [
                    "manifest.json",
                    "bootstrap.js",
                    "locales/en.json",
                    "locales/pt-BR.json",
                    "_locales/en/messages.json",
                    "_locales/pt_BR/messages.json",
                ],
            )

    def test_manifest_localization_placeholders_and_message_catalogs(self):
        plugin_dir = REPO_ROOT / "zotero_sync_recognizer"
        manifest = json.loads((plugin_dir / "manifest.json").read_text(encoding="utf-8"))

        self.assertEqual(manifest.get("default_locale"), "en")
        self.assertEqual(manifest.get("name"), "__MSG_extensionName__")
        self.assertEqual(manifest.get("description"), "__MSG_extensionDescription__")
        self.assertEqual(
            manifest.get("applications", {}).get("zotero", {}).get("id"),
            "zotero-sync-recognizer@luascfl.github.io",
        )

        catalogs = {}
        for locale_dir in ("en", "pt_BR"):
            catalog_path = plugin_dir / "_locales" / locale_dir / "messages.json"
            self.assertTrue(catalog_path.is_file(), f"Missing message catalog: {catalog_path}")
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            self.assertIsInstance(catalog, dict)
            for key in ("extensionName", "extensionDescription"):
                entry = catalog.get(key)
                self.assertIsInstance(entry, dict, f"{locale_dir}.{key} must be a message object")
                message = entry.get("message")
                self.assertIsInstance(message, str, f"{locale_dir}.{key}.message must be a string")
                self.assertTrue(message.strip(), f"{locale_dir}.{key}.message must not be empty")
            catalogs[locale_dir] = catalog

        self.assertEqual(catalogs["en"]["extensionName"]["message"], "Zotero Sync Recognizer")
        self.assertEqual(
            catalogs["en"]["extensionDescription"]["message"],
            "Recognizes local PDFs and shows the Zotero sync status",
        )
        self.assertNotEqual(
            catalogs["pt_BR"]["extensionName"]["message"],
            catalogs["en"]["extensionName"]["message"],
        )
        self.assertNotEqual(
            catalogs["pt_BR"]["extensionDescription"]["message"],
            catalogs["en"]["extensionDescription"]["message"],
        )


class DesktopImportEndpointSecurityTests(unittest.TestCase):
    def _invoke_import(self, home_dir: Path, payload: dict) -> dict:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to verify zotero_sync_recognizer/bootstrap.js")
        proc = subprocess.run(
            [
                node,
                "-e",
                NODE_IMPORT_HARNESS,
                str(PLUGIN_BOOTSTRAP_PATH),
                str(home_dir),
                json.dumps(payload),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(proc.stdout)

    def _create_staging_env(self, root: Path) -> tuple[Path, Path, Path]:
        home = root / "home"
        staging = home / ".cache" / "zotero_sync_webdav" / "logs" / "desktop-import-staging"
        batch_dir = staging / "zotero-import-abc123"
        batch_dir.mkdir(parents=True)
        return home, staging, batch_dir

    def test_allows_regular_staged_pdf_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, _staging, batch_dir = self._create_staging_env(root)
            staged_pdf = batch_dir / "paper.pdf"
            staged_pdf.write_bytes(b"%PDF-1.7\n%valid\n")

            result = self._invoke_import(
                home,
                {"filePath": str(staged_pdf), "autoRecognize": False},
            )

        self.assertEqual(result["status"], 200)
        self.assertEqual(len(result["importCalls"]), 1)
        self.assertEqual(result["importCalls"][0]["file"], str(staged_pdf.resolve()))

    def test_allows_uppercase_pdf_extension_in_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, _staging, batch_dir = self._create_staging_env(root)
            staged_pdf = batch_dir / "ARTICLE.PDF"
            staged_pdf.write_bytes(b"%PDF-1.4\nbody")

            result = self._invoke_import(
                home,
                {"filePath": str(staged_pdf), "autoRecognize": False},
            )

        self.assertEqual(result["status"], 200)
        self.assertEqual(len(result["importCalls"]), 1)

    def test_rejects_file_outside_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, _staging, _batch_dir = self._create_staging_env(root)
            outside_pdf = root / "outside.pdf"
            outside_pdf.write_bytes(b"%PDF-1.7\nsecret")

            result = self._invoke_import(
                home,
                {"filePath": str(outside_pdf), "autoRecognize": False},
            )

        self.assertEqual(result["status"], 400)
        self.assertEqual(result["importCalls"], [])
        self.assertNotIn(str(outside_pdf), result["body"].get("error", ""))

    def test_rejects_parent_traversal_escaping_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, _staging, batch_dir = self._create_staging_env(root)
            outside_pdf = root / "canary.pdf"
            outside_pdf.write_bytes(b"%PDF-1.7\nsecret")
            traversal_path = os.path.join(str(batch_dir), "..", "..", "..", "..", "..", "..", "canary.pdf")

            result = self._invoke_import(
                home,
                {"filePath": traversal_path, "autoRecognize": False},
            )

        self.assertEqual(result["status"], 400)
        self.assertEqual(result["importCalls"], [])

    def test_rejects_sibling_prefix_directory_bypass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, staging, _batch_dir = self._create_staging_env(root)
            evil_sibling = staging.parent / "desktop-import-staging-evil"
            evil_sibling.mkdir()
            evil_pdf = evil_sibling / "paper.pdf"
            evil_pdf.write_bytes(b"%PDF-1.7\nevil")

            result = self._invoke_import(
                home,
                {"filePath": str(evil_pdf), "autoRecognize": False},
            )

        self.assertEqual(result["status"], 400)
        self.assertEqual(result["importCalls"], [])

    def test_rejects_symlinks_inside_staging_and_symlink_parents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, staging, batch_dir = self._create_staging_env(root)
            outside_dir = root / "outside"
            outside_dir.mkdir()
            outside_pdf = outside_dir / "secret.pdf"
            outside_pdf.write_bytes(b"%PDF-1.7\nsecret")

            staged_real = batch_dir / "real.pdf"
            staged_real.write_bytes(b"%PDF-1.7\nreal")

            symlink_outside = batch_dir / "link-out.pdf"
            symlink_outside.symlink_to(outside_pdf)

            symlink_inside = batch_dir / "link-in.pdf"
            symlink_inside.symlink_to(staged_real)

            symlink_parent = staging / "evil-link-dir"
            symlink_parent.symlink_to(outside_dir)
            via_symlink_parent = symlink_parent / "secret.pdf"

            for candidate in (symlink_outside, symlink_inside, via_symlink_parent):
                with self.subTest(candidate=candidate.name):
                    result = self._invoke_import(
                        home,
                        {"filePath": str(candidate), "autoRecognize": False},
                    )
                    self.assertEqual(result["status"], 400)
                    self.assertEqual(result["importCalls"], [])

    def test_rejects_non_pdf_and_invalid_staged_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, _staging, batch_dir = self._create_staging_env(root)

            wrong_ext = batch_dir / "notes.txt"
            wrong_ext.write_bytes(b"%PDF-1.7\nstill-txt")

            fake_pdf = batch_dir / "fake.pdf"
            fake_pdf.write_bytes(b"not a pdf at all")

            dir_named_pdf = batch_dir / "folder.pdf"
            dir_named_pdf.mkdir()

            missing_pdf = batch_dir / "missing.pdf"

            cases = [
                str(wrong_ext),
                str(fake_pdf),
                str(dir_named_pdf),
                str(missing_pdf),
                "",
                "   ",
                None,
                12345,
            ]
            for file_path in cases:
                with self.subTest(file_path=file_path):
                    result = self._invoke_import(
                        home,
                        {"filePath": file_path, "autoRecognize": False},
                    )
                    self.assertEqual(result["status"], 400)
                    self.assertEqual(result["importCalls"], [])

    def test_packaged_xpi_matches_plugin_bootstrap_source(self):
        with zipfile.ZipFile(PACKAGED_XPI_PATH, "r") as archive:
            packaged_bootstrap = archive.read("bootstrap.js").decode("utf-8")
        self.assertEqual(packaged_bootstrap, PLUGIN_BOOTSTRAP_PATH.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
