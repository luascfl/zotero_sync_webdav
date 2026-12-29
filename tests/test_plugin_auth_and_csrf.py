import http.server
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import zotero_sync_webdav as zsync


class PluginAuthTokenTests(unittest.TestCase):
    def test_ensure_plugin_auth_token_creates_private_file_and_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            token_path = Path(tmp) / "cfg" / "plugin_auth_token"

            token = zsync.ensure_plugin_auth_token(token_path)

            self.assertGreaterEqual(len(token), 64)
            self.assertTrue(token_path.is_file())
            self.assertEqual(token_path.read_text(encoding="utf-8").strip(), token)
            self.assertEqual(stat.S_IMODE(token_path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)
            # Atomic write must not leave stray temp files behind.
            self.assertEqual(list(token_path.parent.iterdir()), [token_path])

            # Subsequent calls return the same token without regenerating it.
            self.assertEqual(zsync.ensure_plugin_auth_token(token_path), token)

    def test_ensure_plugin_auth_token_tightens_loose_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "cfg"
            cfg_dir.mkdir(mode=0o755)
            token_path = cfg_dir / "plugin_auth_token"
            token_path.write_text("existing-secret-token\n", encoding="utf-8")
            os.chmod(cfg_dir, 0o755)
            os.chmod(token_path, 0o644)

            token = zsync.ensure_plugin_auth_token(token_path)

            self.assertEqual(token, "existing-secret-token")
            self.assertEqual(stat.S_IMODE(cfg_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)


class RequestLocalJsonAuthHeaderTests(unittest.TestCase):
    def setUp(self):
        self.received = []
        received = self.received

        class RecordingHandler(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length).decode("utf-8") if length else ""
                received.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                payload = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._handle()

            def do_POST(self):
                self._handle()

            def log_message(self, format, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), RecordingHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_attaches_token_only_to_recognizer_plugin_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            token_path = Path(tmp) / "plugin_auth_token"
            with patch.object(zsync, "PLUGIN_AUTH_TOKEN_FILE", token_path):
                status_connector, _ = zsync.request_local_json(
                    f"http://127.0.0.1:{self.port}/connector/ping",
                    timeout_seconds=3,
                )
                status_ping, _ = zsync.request_local_json(
                    f"http://127.0.0.1:{self.port}/zoteroSyncRecognize/ping",
                    timeout_seconds=3,
                )
                status_import, _ = zsync.request_local_json(
                    f"http://127.0.0.1:{self.port}/zoteroSyncRecognize/import",
                    payload={"filePath": "/tmp/example.pdf"},
                    timeout_seconds=3,
                )
                status_recognize, _ = zsync.request_local_json(
                    f"http://127.0.0.1:{self.port}/zoteroSyncRecognize/recognize",
                    payload={"itemKeys": ["ABC12345"]},
                    timeout_seconds=3,
                )
                status_discard, _ = zsync.request_local_json(
                    f"http://127.0.0.1:{self.port}/zoteroSyncRecognize/discard",
                    payload={"itemKey": "ABC12345"},
                    timeout_seconds=3,
                )
                expected_token = token_path.read_text(encoding="utf-8").strip()

        self.assertEqual(status_connector, 200)
        self.assertEqual(status_ping, 200)
        self.assertEqual(status_import, 200)
        self.assertEqual(status_recognize, 200)
        self.assertEqual(status_discard, 200)
        self.assertEqual(len(self.received), 5)

        # /connector/ping must NOT receive the custom auth token header.
        self.assertEqual(self.received[0]["path"], "/connector/ping")
        self.assertNotIn("x-zotero-sync-token", self.received[0]["headers"])

        # All /zoteroSyncRecognize/* calls MUST send the shared secret token.
        for req in self.received[1:]:
            self.assertEqual(req["headers"].get("x-zotero-sync-token"), expected_token)
        self.assertEqual(self.received[1]["method"], "GET")
        for req in self.received[2:]:
            self.assertEqual(req["method"], "POST")
            self.assertEqual(req["headers"].get("content-type"), "application/json")


class BootstrapSecurityHarnessTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js harness")
    def test_bootstrap_endpoints_block_csrf_unauth_and_out_of_staging_paths(self):
        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_path = repo_root / "zotero_sync_recognizer" / "bootstrap.js"

        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const crypto = require("crypto");
            const fs = require("fs");
            const http = require("http");
            const path = require("path");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            const fakeHome = process.argv[2];

            const debugLogs = [];
            const errorLogs = [];
            const calls = { importFromFile: [], eraseTx: [], recognizeItems: [] };

            const fakeStandaloneItem = {
                id: 101,
                key: "CANARY01",
                libraryID: 1,
                attachmentFilename: "sample.pdf",
                getField: () => "Sample",
                isAttachment: () => true,
                isTopLevelItem: () => true,
                getCollections: () => [],
                eraseTx: async () => { calls.eraseTx.push("CANARY01"); },
                saveTx: async () => {},
            };

            function makeNsIFile(initialPath) {
                if (typeof initialPath !== "string" || !path.isAbsolute(initialPath)) {
                    throw new Error("NS_ERROR_FILE_UNRECOGNIZED_PATH");
                }
                let currentPath = initialPath;
                return {
                    get path() { return currentPath; },
                    get leafName() { return path.basename(currentPath); },
                    get parent() {
                        const parentPath = path.dirname(currentPath);
                        return parentPath === currentPath ? null : makeNsIFile(parentPath);
                    },
                    exists() {
                        try { fs.statSync(currentPath); return true; } catch (_e) { return false; }
                    },
                    isSymlink() {
                        try { return fs.lstatSync(currentPath).isSymbolicLink(); } catch (_e) { return false; }
                    },
                    isFile() {
                        try { return fs.statSync(currentPath).isFile(); } catch (_e) { return false; }
                    },
                    isDirectory() {
                        try { return fs.statSync(currentPath).isDirectory(); } catch (_e) { return false; }
                    },
                    normalize() {
                        currentPath = fs.realpathSync(currentPath);
                    },
                };
            }

            const endpoints = {};
            const Zotero = {
                debug: (msg) => debugLogs.push(String(msg)),
                logError: (err) => errorLogs.push(String(err && err.stack ? err.stack : err)),
                getMainWindows: () => [],
                Libraries: { userLibraryID: 1 },
                Server: { Endpoints: endpoints },
                File: {
                    pathToFile: (p) => makeNsIFile(p),
                    getContentsAsync: async (p) => fs.promises.readFile(p, "utf8"),
                    putContentsAsync: async (p, content) => {
                        await fs.promises.mkdir(path.dirname(p), { recursive: true, mode: 0o700 });
                        await fs.promises.writeFile(p, content, { mode: 0o600 });
                    },
                },
                Items: {
                    getByLibraryAndKeyAsync: async (_lib, key) => (key === "CANARY01" ? fakeStandaloneItem : null),
                    getAsync: async (id) => (id === 101 ? fakeStandaloneItem : null),
                },
                Collections: {
                    getByLibraryAndKeyAsync: async () => null,
                },
                Attachments: {
                    importFromFile: async (opts) => {
                        calls.importFromFile.push(opts);
                        return {
                            id: 202,
                            key: "NEWATT01",
                            attachmentFilename: path.basename(opts.file),
                            getField: () => "Imported",
                        };
                    },
                },
                RecognizeDocument: {
                    canRecognize: () => true,
                    recognizeItems: async (items) => {
                        calls.recognizeItems.push(items.map((i) => i.key));
                    },
                },
                Item: function () {
                    this.id = 303;
                    this.key = "PARENT01";
                    this.fields = {};
                    this.setField = (k, v) => { this.fields[k] = v; };
                    this.getField = (k) => this.fields[k] || "";
                    this.addToCollection = () => {};
                    this.saveTx = async () => {};
                },
            };

            const IOUtils = {
                readUTF8: async (p) => fs.promises.readFile(p, "utf8"),
                writeUTF8: async (p, data) => fs.promises.writeFile(p, data, "utf8"),
                makeDirectory: async (p, opts) => fs.promises.mkdir(p, { recursive: true, mode: (opts && opts.permissions) || 0o700 }),
                setPermissions: async (p, mode) => fs.promises.chmod(p, mode),
                move: async (src, dst) => fs.promises.rename(src, dst),
            };

            const sandbox = {
                Zotero,
                IOUtils,
                Services: { dirsvc: { get: () => ({ path: fakeHome }) } },
                Ci: { nsIFile: {} },
                crypto: crypto.webcrypto,
                Map,
                Uint8Array,
                URL,
                setTimeout,
                clearTimeout,
            };

            const code = fs.readFileSync(bootstrapPath, "utf8");
            vm.runInNewContext(code, sandbox, { filename: bootstrapPath });
            sandbox.startup();

            function dispatchToEndpoint(req, rawBody, enforceServerDataTypes) {
                return new Promise((resolve) => {
                    const EndpointCtor = endpoints[req.url];
                    if (!EndpointCtor) {
                        resolve({ status: 404, body: '{"error":"Not Found"}' });
                        return;
                    }
                    const ep = new EndpointCtor();
                    if (ep.supportedMethods && !ep.supportedMethods.includes(req.method)) {
                        resolve({ status: 405, body: '{"error":"Method Not Allowed"}' });
                        return;
                    }
                    const ct = (req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
                    if (enforceServerDataTypes && ep.supportedDataTypes && !ep.supportedDataTypes.includes(ct)) {
                        resolve({ status: 415, body: '{"error":"Unsupported Media Type"}' });
                        return;
                    }
                    let parsedData = rawBody;
                    if (ct === "application/json" && rawBody) {
                        try {
                            parsedData = JSON.parse(rawBody);
                        } catch (_e) {
                            resolve({ status: 400, body: '{"error":"Invalid JSON"}' });
                            return;
                        }
                    }
                    if (EndpointCtor.prototype.init.length !== 1) {
                        resolve({ status: 500, body: '{"error":"Expected init.length === 1"}' });
                        return;
                    }
                    Promise.resolve(
                        ep.init({ method: req.method, headers: req.headers, data: parsedData })
                    ).then(
                        ([status, _contentType, responseBody]) => {
                            resolve({ status, body: responseBody });
                        },
                        (err) => {
                            resolve({ status: 500, body: JSON.stringify({ error: String(err) }) });
                        }
                    );
                });
            }

            function sendRequest(port, reqPath, headers, payload, method = "POST") {
                return new Promise((resolve, reject) => {
                    const body = payload === undefined ? "" : (typeof payload === "string" ? payload : JSON.stringify(payload));
                    const req = http.request(
                        {
                            host: "127.0.0.1",
                            port,
                            path: reqPath,
                            method,
                            headers: {
                                ...headers,
                                ...(body ? { "Content-Length": Buffer.byteLength(body) } : {}),
                            },
                        },
                        (res) => {
                            let chunks = "";
                            res.setEncoding("utf8");
                            res.on("data", (c) => { chunks += c; });
                            res.on("end", () => resolve({ status: res.statusCode, body: chunks }));
                        }
                    );
                    req.on("error", reject);
                    if (body) req.write(body);
                    req.end();
                });
            }

            (async () => {
                // Wait briefly for startup() async token provisioning.
                const tokenPath = path.join(fakeHome, ".config", "zotero_sync_webdav", "plugin_auth_token");
                for (let i = 0; i < 50 && !fs.existsSync(tokenPath); i++) {
                    await new Promise((r) => setTimeout(r, 20));
                }
                assert(fs.existsSync(tokenPath), "startup() must auto-provision token file");
                const token = fs.readFileSync(tokenPath, "utf8").trim();
                assert(token.length >= 64, "token must be at least 256 bits hex");
                assert.strictEqual(fs.statSync(path.dirname(tokenPath)).mode & 0o777, 0o700);
                assert.strictEqual(fs.statSync(tokenPath).mode & 0o777, 0o600);

                // Verify supportedDataTypes is omitted on /ping and declared on all three POST endpoints.
                assert.strictEqual(
                    new endpoints["/zoteroSyncRecognize/ping"]().supportedDataTypes,
                    undefined,
                    "/zoteroSyncRecognize/ping must omit supportedDataTypes"
                );
                for (const p of ["/zoteroSyncRecognize/recognize", "/zoteroSyncRecognize/import", "/zoteroSyncRecognize/discard"]) {
                    const ep = new endpoints[p]();
                    assert.deepStrictEqual(Array.from(ep.supportedDataTypes), ["application/json"], `${p} must set supportedDataTypes`);
                }

                const server = http.createServer((req, res) => {
                    let body = "";
                    req.setEncoding("utf8");
                    req.on("data", (c) => { body += c; });
                    req.on("end", async () => {
                        const result = await dispatchToEndpoint(req, body, true);
                        res.writeHead(result.status, { "Content-Type": "application/json" });
                        res.end(result.body);
                    });
                });

                await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
                const port = server.address().port;

                try {
                    const stagingDir = path.join(fakeHome, ".cache", "zotero_sync_webdav", "logs", "desktop-import-staging");
                    const stagedPdf = path.join(stagingDir, "zotero-import-abc", "canary.pdf");
                    fs.mkdirSync(path.dirname(stagedPdf), { recursive: true });
                    fs.writeFileSync(stagedPdf, "%PDF-1.7\\n%canary\\n");
                    const outsidePdf = path.join(fakeHome, "canary.pdf");
                    fs.writeFileSync(outsidePdf, "%PDF-1.7\\n%outside\\n");
                    const traversalPdf = path.join(stagingDir, "..", "..", "canary.pdf");

                    // --- Acceptance Criteria Proof Checks ---
                    const csrfImport = await sendRequest(port, "/zoteroSyncRecognize/import",
                        { "Content-Type": "text/plain", Origin: "https://untrusted.invalid" },
                        { filePath: outsidePdf, autoRecognize: false });
                    assert([401, 403, 415].includes(csrfImport.status), `csrfImport got ${csrfImport.status}`);

                    const csrfDiscard = await sendRequest(port, "/zoteroSyncRecognize/discard",
                        { "Content-Type": "text/plain", Origin: "https://untrusted.invalid" },
                        { itemKey: "CANARY01" });
                    assert([401, 403, 415].includes(csrfDiscard.status), `csrfDiscard got ${csrfDiscard.status}`);

                    const csrfRecognize = await sendRequest(port, "/zoteroSyncRecognize/recognize",
                        { "Content-Type": "text/plain", Origin: "https://untrusted.invalid" },
                        { itemKeys: ["CANARY01"] });
                    assert([401, 403, 415].includes(csrfRecognize.status), `csrfRecognize got ${csrfRecognize.status}`);

                    const unauthImport = await sendRequest(port, "/zoteroSyncRecognize/import",
                        { "Content-Type": "application/json" },
                        { filePath: stagedPdf, autoRecognize: false });
                    assert.strictEqual(unauthImport.status, 401);

                    // Even if server doesn't enforce supportedDataTypes, guardRequest blocks every endpoint.
                    for (const p of ["/zoteroSyncRecognize/ping", "/zoteroSyncRecognize/recognize", "/zoteroSyncRecognize/import", "/zoteroSyncRecognize/discard"]) {
                        const rOrigin = await dispatchToEndpoint(
                            { url: p, method: "POST", headers: { host: `127.0.0.1:${port}`, "content-type": "application/json", origin: "https://evil.invalid", "x-zotero-sync-token": token } },
                            "{}",
                            false
                        );
                        assert.strictEqual(rOrigin.status, 403, `${p} must reject Origin`);

                        const rReferer = await dispatchToEndpoint(
                            { url: p, method: "POST", headers: { host: `127.0.0.1:${port}`, "content-type": "application/json", referer: "https://evil.invalid/page", "x-zotero-sync-token": token } },
                            "{}",
                            false
                        );
                        assert.strictEqual(rReferer.status, 403, `${p} must reject Referer`);

                        const rHost = await dispatchToEndpoint(
                            { url: p, method: "POST", headers: { host: "evil.invalid:23119", "content-type": "application/json", "x-zotero-sync-token": token } },
                            "{}",
                            false
                        );
                        assert.strictEqual(rHost.status, 403, `${p} must reject non-loopback Host`);

                        const rText = await dispatchToEndpoint(
                            { url: p, method: "POST", headers: { host: `127.0.0.1:${port}`, "content-type": "text/plain", "x-zotero-sync-token": token } },
                            "{}",
                            false
                        );
                        assert.strictEqual(rText.status, 415, `${p} must reject text/plain`);

                        const rWrongToken = await dispatchToEndpoint(
                            { url: p, method: "POST", headers: { host: `127.0.0.1:${port}`, "content-type": "application/json", "x-zotero-sync-token": "wrong-token" } },
                            "{}",
                            false
                        );
                        assert.strictEqual(rWrongToken.status, 401, `${p} must reject wrong token`);
                    }

                    // Staging directory enforcement (defense in depth).
                    const outsideImport = await sendRequest(port, "/zoteroSyncRecognize/import",
                        { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                        { filePath: outsidePdf, autoRecognize: false });
                    assert.strictEqual(outsideImport.status, 400);

                    const traversalImport = await sendRequest(port, "/zoteroSyncRecognize/import",
                        { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                        { filePath: traversalPdf, autoRecognize: false });
                    assert.strictEqual(traversalImport.status, 400);

                    // None of the blocked calls may have reached side-effecting operations.
                    assert.strictEqual(calls.importFromFile.length, 0);
                    assert.strictEqual(calls.eraseTx.length, 0);
                    assert.strictEqual(calls.recognizeItems.length, 0);

                    // --- Legitimate authenticated calls must succeed ---
                    const okPing = await sendRequest(port, "/zoteroSyncRecognize/ping",
                        { "X-Zotero-Sync-Token": token },
                        undefined,
                        "GET");
                    assert.strictEqual(okPing.status, 200);
                    assert.strictEqual(JSON.parse(okPing.body).ok, true);

                    const okImport = await sendRequest(port, "/zoteroSyncRecognize/import",
                        { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                        { filePath: stagedPdf, autoRecognize: false });
                    assert.strictEqual(okImport.status, 200);
                    assert.strictEqual(calls.importFromFile.length, 1);
                    assert.strictEqual(calls.importFromFile[0].file, fs.realpathSync(stagedPdf));

                    const okRecognize = await sendRequest(port, "/zoteroSyncRecognize/recognize",
                        { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                        { itemKeys: ["CANARY01"] });
                    assert.strictEqual(okRecognize.status, 200);
                    assert.strictEqual(calls.recognizeItems.length, 1);

                    const okDiscard = await sendRequest(port, "/zoteroSyncRecognize/discard",
                        { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                        { itemKey: "CANARY01" });
                    assert.strictEqual(okDiscard.status, 200);
                    assert.strictEqual(calls.eraseTx.length, 1);

                    // --- Unified error handling: custom e.status propagation and 500 fallback ---
                    const errorLogsBefore = errorLogs.length;

                    // 1. Custom e.status propagation on /ping (previously hardcoded 500).
                    const origGuardRequest = sandbox.guardRequest;
                    sandbox.guardRequest = async () => {
                        const err = new Error("service temporarily unavailable");
                        err.status = 503;
                        throw err;
                    };
                    try {
                        const pingCustomErr = await sendRequest(port, "/zoteroSyncRecognize/ping",
                            { "X-Zotero-Sync-Token": token },
                            undefined,
                            "GET");
                        assert.strictEqual(pingCustomErr.status, 503);
                        assert.strictEqual(JSON.parse(pingCustomErr.body).error, "service temporarily unavailable");
                    } finally {
                        sandbox.guardRequest = origGuardRequest;
                    }

                    // 2. Custom e.status propagation and non-Error fallback on POST endpoint.
                    const origGetByLibraryAndKeyAsync = Zotero.Items.getByLibraryAndKeyAsync;
                    Zotero.Items.getByLibraryAndKeyAsync = async () => {
                        const err = new Error("unprocessable entity");
                        err.status = 422;
                        throw err;
                    };
                    try {
                        const recognizeCustomErr = await sendRequest(port, "/zoteroSyncRecognize/recognize",
                            { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                            { itemKeys: ["CANARY01"] });
                        assert.strictEqual(recognizeCustomErr.status, 422);
                        assert.strictEqual(JSON.parse(recognizeCustomErr.body).error, "unprocessable entity");

                        Zotero.Items.getByLibraryAndKeyAsync = async () => {
                            throw "raw failure string";
                        };
                        const recognizeNonError = await sendRequest(port, "/zoteroSyncRecognize/recognize",
                            { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                            { itemKeys: ["CANARY01"] });
                        assert.strictEqual(recognizeNonError.status, 500);
                        assert.strictEqual(JSON.parse(recognizeNonError.body).error, "raw failure string");
                    } finally {
                        Zotero.Items.getByLibraryAndKeyAsync = origGetByLibraryAndKeyAsync;
                    }

                    // 3. Default 500 fallback for Error without .status.
                    const discardMissing = await sendRequest(port, "/zoteroSyncRecognize/discard",
                        { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                        { itemKey: "MISSING01" });
                    assert.strictEqual(discardMissing.status, 500);
                    assert.strictEqual(
                        JSON.parse(discardMissing.body).error,
                        "Only standalone attachments can be discarded"
                    );

                    // 5xx errors (503 on /ping, 500 non-Error on /recognize, 500 Error on /discard)
                    // must be logged via Zotero.logError; 4xx client errors (422) must not be logged.
                    assert.strictEqual(errorLogs.length, errorLogsBefore + 3, "Zotero.logError must record 5xx thrown errors only");

                    // 4. removeEndpoints / shutdown cleanup removes all four registered routes.
                    sandbox.shutdown();
                    for (const p of ["/zoteroSyncRecognize/ping", "/zoteroSyncRecognize/recognize", "/zoteroSyncRecognize/import", "/zoteroSyncRecognize/discard"]) {
                        assert.strictEqual(
                            Object.prototype.hasOwnProperty.call(endpoints, p),
                            false,
                            `shutdown() must remove ${p}`
                        );
                        const afterShutdown = await sendRequest(port, p,
                            { "Content-Type": "application/json", "X-Zotero-Sync-Token": token },
                            p.endsWith("/ping") ? undefined : {},
                            p.endsWith("/ping") ? "GET" : "POST");
                        assert.strictEqual(afterShutdown.status, 404, `${p} must return 404 after shutdown`);
                    }

                    // Token must never appear in debug or error logs.
                    const allLogs = [...debugLogs, ...errorLogs].join("\\n");
                    assert(!allLogs.includes(token), "auth token must never be logged");
                } finally {
                    server.close();
                }
            })().catch((err) => {
                console.error(err);
                process.exit(1);
            });
            """
        )

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                ["node", "-e", harness_script, str(bootstrap_path), tmp],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Node bootstrap harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


class CommittedXpiParityAndSecurityTests(unittest.TestCase):
    def test_committed_xpi_matches_plugin_source_and_builder(self):
        repo_root = Path(__file__).resolve().parent.parent
        xpi_path = repo_root / "zotero-sync-recognizer.xpi"
        if not xpi_path.exists():
            self.skipTest("zotero-sync-recognizer.xpi is not present in repository")

        plugin_dir = repo_root / "zotero_sync_recognizer"
        expected_entries = [
            "manifest.json",
            "bootstrap.js",
            "locales/en.json",
            "locales/pt-BR.json",
            "_locales/en/messages.json",
            "_locales/pt_BR/messages.json",
        ]

        with zipfile.ZipFile(xpi_path, "r") as committed_zip:
            self.assertEqual(committed_zip.namelist(), expected_entries)
            for name in expected_entries:
                self.assertEqual(
                    committed_zip.read(name),
                    (plugin_dir / name).read_bytes(),
                    f"{name} inside zotero-sync-recognizer.xpi is out of sync with zotero_sync_recognizer/{name}",
                )

            built_bytes = zsync.build_desktop_recognizer_xpi()
            with zipfile.ZipFile(io.BytesIO(built_bytes), "r") as built_zip:
                self.assertEqual(committed_zip.namelist(), built_zip.namelist())
                for name in built_zip.namelist():
                    self.assertEqual(
                        committed_zip.read(name),
                        built_zip.read(name),
                        f"{name} inside zotero-sync-recognizer.xpi differs from build_desktop_recognizer_xpi()",
                    )

    @unittest.skipUnless(shutil.which("node"), "node is required to execute extracted XPI bootstrap.js")
    def test_committed_xpi_bootstrap_rejects_unauthenticated_cross_origin_requests(self):
        repo_root = Path(__file__).resolve().parent.parent
        xpi_path = repo_root / "zotero-sync-recognizer.xpi"
        if not xpi_path.exists():
            self.skipTest("zotero-sync-recognizer.xpi is not present in repository")

        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const crypto = require("crypto");
            const fs = require("fs");
            const path = require("path");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            const fakeHome = process.argv[2];
            const canaryFile = path.join(fakeHome, "outside-staging-canary.pdf");
            fs.writeFileSync(canaryFile, "%PDF-1.4\\n%canary\\n", "utf8");

            const importedFiles = [];
            const endpoints = {};
            const Zotero = {
                debug: () => {},
                logError: () => {},
                getMainWindows: () => [],
                Libraries: { userLibraryID: 1 },
                Server: { Endpoints: endpoints },
                File: {
                    getContentsAsync: async (p) => fs.promises.readFile(p, "utf8"),
                    putContentsAsync: async (p, content) => {
                        await fs.promises.mkdir(path.dirname(p), { recursive: true, mode: 0o700 });
                        await fs.promises.writeFile(p, content, { mode: 0o600 });
                    },
                },
                Items: {
                    getByLibraryAndKeyAsync: async () => null,
                    getAsync: async () => null,
                },
                Collections: {
                    getByLibraryAndKeyAsync: async () => null,
                },
                Attachments: {
                    importFromFile: async (opts) => {
                        importedFiles.push(opts && opts.file ? opts.file : opts);
                        return {
                            id: 202,
                            key: "NEWATT01",
                            attachmentFilename: path.basename(opts.file),
                            getField: () => "Imported",
                        };
                    },
                },
                RecognizeDocument: {
                    canRecognize: () => false,
                    recognizeItems: async () => {},
                },
            };

            const IOUtils = {
                readUTF8: async (p) => fs.promises.readFile(p, "utf8"),
                writeUTF8: async (p, data) => fs.promises.writeFile(p, data, "utf8"),
                makeDirectory: async (p, opts) => fs.promises.mkdir(p, { recursive: true, mode: (opts && opts.permissions) || 0o700 }),
                setPermissions: async (p, mode) => fs.promises.chmod(p, mode),
                move: async (src, dst) => fs.promises.rename(src, dst),
            };

            const sandbox = {
                Zotero,
                IOUtils,
                Services: { dirsvc: { get: () => ({ path: fakeHome }) } },
                Ci: { nsIFile: {} },
                crypto: crypto.webcrypto,
                Map,
                Uint8Array,
                URL,
                setTimeout,
                clearTimeout,
            };

            const code = fs.readFileSync(bootstrapPath, "utf8");
            vm.runInNewContext(code, sandbox, { filename: bootstrapPath });
            sandbox.startup();

            function invokeEndpoint(endpointPath, requestData) {
                const EndpointCtor = endpoints[endpointPath];
                assert(EndpointCtor, `Endpoint ${endpointPath} must be registered`);
                assert.strictEqual(
                    EndpointCtor.prototype.init.length,
                    1,
                    `Expected single-parameter async init for ${endpointPath}`
                );
                const ep = new EndpointCtor();
                return Promise.resolve(ep.init(requestData)).then(
                    ([status, contentType, body]) => ({ status, contentType, body })
                );
            }

            (async () => {
                const pingRes = await invokeEndpoint("/zoteroSyncRecognize/ping", {
                    method: "GET",
                    headers: { origin: "https://example.invalid", host: "evil.invalid:23119" },
                    data: "",
                });
                const importRes = await invokeEndpoint("/zoteroSyncRecognize/import", {
                    method: "POST",
                    headers: {
                        origin: "https://example.invalid",
                        host: "evil.invalid:23119",
                        "content-type": "text/plain",
                    },
                    data: JSON.stringify({ filePath: canaryFile, autoRecognize: false }),
                });

                assert(
                    [401, 403, 415].includes(pingRes.status),
                    `Expected /zoteroSyncRecognize/ping to reject unauthenticated cross-origin request, got ${pingRes.status}: ${pingRes.body}`
                );
                assert(
                    [401, 403, 415].includes(importRes.status),
                    `Expected /zoteroSyncRecognize/import to reject unauthenticated cross-origin text/plain request, got ${importRes.status}: ${importRes.body}`
                );
                assert.deepStrictEqual(
                    importedFiles,
                    [],
                    `Zotero.Attachments.importFromFile must not be called, got: ${JSON.stringify(importedFiles)}`
                );
            })().catch((err) => {
                console.error(err);
                process.exit(1);
            });
            """
        )

        with tempfile.TemporaryDirectory() as tmp:
            extracted_bootstrap = Path(tmp) / "bootstrap.js"
            with zipfile.ZipFile(xpi_path, "r") as archive:
                extracted_bootstrap.write_bytes(archive.read("bootstrap.js"))

            fake_home = Path(tmp) / "home"
            fake_home.mkdir()

            proc = subprocess.run(
                ["node", "-e", harness_script, str(extracted_bootstrap), str(fake_home)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Committed XPI security check failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
