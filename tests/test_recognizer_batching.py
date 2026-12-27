import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


class RecognizerBatchingTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js unit tests")
    def test_recognizer_batching_lookups_transactions_and_fallbacks(self):
        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_path = repo_root / "zotero_sync_recognizer" / "bootstrap.js"

        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const crypto = require("crypto");
            const fs = require("fs");
            const path = require("path");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            const fakeHome = process.argv[2];
            const bootstrapCode = fs.readFileSync(bootstrapPath, "utf8");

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

            function delay(ms) {
                return new Promise((resolve) => setTimeout(resolve, ms));
            }

            function createHarness(options = {}) {
                const {
                    supportAsyncKeyLookup = true,
                    supportArrayGetAsync = true,
                    throwOnArrayGetAsync = false,
                    supportExecuteTransaction = true,
                    supportSave = true,
                    lookupDelayMs = 2,
                } = options;

                const stats = {
                    getByLibraryAndKeyAsync: 0,
                    getByLibraryAndKeySync: 0,
                    getAsyncCalls: [],
                    executeTransactionCalls: 0,
                    saveCalls: 0,
                    saveTxCalls: 0,
                    parentCollectionsAtSave: [],
                    revealSelectItemsCalls: [],
                    inFlightLookups: 0,
                    maxConcurrentLookups: 0,
                };

                const itemsByKey = new Map();
                const itemsByID = new Map();
                const collectionsByKey = new Map();
                let nextGeneratedID = 5000;
                const endpoints = {};

                function registerItem(item) {
                    itemsByKey.set(`${item.libraryID}:${item.key}`, item);
                    itemsByID.set(item.id, item);
                    return item;
                }

                function makeItem({
                    id,
                    key,
                    libraryID = 1,
                    title = "",
                    attachmentFilename = "",
                    isAttachment = true,
                    isTopLevel = true,
                    parentID = null,
                    collections = [],
                    recognizable = true,
                }) {
                    const fields = { title };
                    const item = {
                        id,
                        key,
                        libraryID,
                        attachmentFilename,
                        parentID,
                        parentItemID: parentID,
                        _isAttachment: isAttachment,
                        _isTopLevel: isTopLevel,
                        _collections: [...collections],
                        _recognizable: recognizable,
                        getField(field) {
                            return fields[field] || "";
                        },
                        setField(field, val) {
                            fields[field] = val;
                        },
                        isAttachment() {
                            return this._isAttachment;
                        },
                        isTopLevelItem() {
                            return this._isTopLevel;
                        },
                        getCollections() {
                            return [...this._collections];
                        },
                        addToCollection(collectionID) {
                            if (!this._collections.includes(collectionID)) {
                                this._collections.push(collectionID);
                            }
                        },
                        async eraseTx() {
                            itemsByKey.delete(`${this.libraryID}:${this.key}`);
                            itemsByID.delete(this.id);
                        },
                        async saveTx() {
                            stats.saveTxCalls += 1;
                            if (this.parentID) {
                                this.parentItemID = this.parentID;
                                this._isTopLevel = false;
                            }
                        },
                    };
                    if (supportSave) {
                        item.save = async function () {
                            stats.saveCalls += 1;
                            if (this.parentID) {
                                this.parentItemID = this.parentID;
                                this._isTopLevel = false;
                            }
                        };
                    }
                    return registerItem(item);
                }

                function ItemCtor(itemType) {
                    this.itemType = itemType;
                    this.id = null;
                    this.key = null;
                    this.libraryID = 1;
                    this._fields = {};
                    this._collections = [];
                    this.setField = (k, v) => { this._fields[k] = v; };
                    this.getField = (k) => this._fields[k] || "";
                    this.addToCollection = (cid) => {
                        if (!this._collections.includes(cid)) {
                            this._collections.push(cid);
                        }
                    };
                    this.getCollections = () => [...this._collections];
                    const persist = () => {
                        if (!this.id) {
                            this.id = nextGeneratedID++;
                            this.key = "FB_" + this.id;
                        }
                        stats.parentCollectionsAtSave.push({
                            key: this.key,
                            title: this.getField("title"),
                            collections: [...this._collections],
                        });
                        registerItem(this);
                    };
                    this.saveTx = async () => {
                        stats.saveTxCalls += 1;
                        persist();
                    };
                    if (supportSave) {
                        this.save = async () => {
                            stats.saveCalls += 1;
                            persist();
                        };
                    }
                }

                async function trackLookup(fn) {
                    stats.inFlightLookups += 1;
                    if (stats.inFlightLookups > stats.maxConcurrentLookups) {
                        stats.maxConcurrentLookups = stats.inFlightLookups;
                    }
                    try {
                        if (lookupDelayMs > 0) {
                            await delay(lookupDelayMs);
                        }
                        return fn();
                    } finally {
                        stats.inFlightLookups -= 1;
                    }
                }

                const ItemsAPI = {
                    getAsync: async (idOrIds) => {
                        stats.getAsyncCalls.push(Array.isArray(idOrIds) ? [...idOrIds] : idOrIds);
                        return trackLookup(() => {
                            if (Array.isArray(idOrIds)) {
                                if (throwOnArrayGetAsync) {
                                    throw new Error("Array getAsync unsupported");
                                }
                                if (!supportArrayGetAsync) {
                                    return null;
                                }
                                return idOrIds.map((id) => itemsByID.get(id)).filter(Boolean);
                            }
                            return itemsByID.get(idOrIds) || null;
                        });
                    },
                };

                if (supportAsyncKeyLookup) {
                    ItemsAPI.getByLibraryAndKeyAsync = async (libID, key) => {
                        stats.getByLibraryAndKeyAsync += 1;
                        return trackLookup(() => itemsByKey.get(`${libID}:${key}`) || null);
                    };
                } else {
                    ItemsAPI.getByLibraryAndKey = (libID, key) => {
                        stats.getByLibraryAndKeySync += 1;
                        return itemsByKey.get(`${libID}:${key}`) || null;
                    };
                }

                const recognizedTransitions = new Map();
                const Zotero = {
                    debug: () => {},
                    logError: (err) => { throw err; },
                    getMainWindows: () => [],
                    getMainWindow: () => ({
                        ZoteroPane: {
                            selectItems: async (ids) => {
                                stats.revealSelectItemsCalls.push([...ids]);
                            },
                        },
                    }),
                    Libraries: { userLibraryID: 1 },
                    Server: { Endpoints: endpoints },
                    Items: ItemsAPI,
                    Collections: {
                        getByLibraryAndKeyAsync: async (libID, key) => collectionsByKey.get(`${libID}:${key}`) || null,
                    },
                    Attachments: {
                        importFromFile: async (opts) => {
                            const id = nextGeneratedID++;
                            const key = "IMP_" + id;
                            const att = makeItem({
                                id,
                                key,
                                libraryID: opts.libraryID || 1,
                                title: opts.title || path.basename(opts.file),
                                attachmentFilename: path.basename(opts.file),
                                isAttachment: true,
                                isTopLevel: !opts.parentItemID,
                                parentID: opts.parentItemID || null,
                                collections: opts.collections || [],
                                recognizable: true,
                            });
                            return att;
                        },
                    },
                    RecognizeDocument: {
                        canRecognize: (item) => Boolean(item && item._recognizable),
                        recognizeItems: async (items) => {
                            for (const item of items) {
                                const parent = recognizedTransitions.get(item.key);
                                if (parent) {
                                    item.parentID = parent.id;
                                    item.parentItemID = parent.id;
                                    item._isTopLevel = false;
                                }
                            }
                        },
                    },
                    Item: ItemCtor,
                    File: {
                        pathToFile: (p) => makeNsIFile(p),
                        getContentsAsync: async (p) => fs.promises.readFile(p, "utf8"),
                        putContentsAsync: async (p, content) => {
                            await fs.promises.mkdir(path.dirname(p), { recursive: true, mode: 0o700 });
                            await fs.promises.writeFile(p, content, { mode: 0o600 });
                        },
                    },
                };

                if (supportExecuteTransaction) {
                    Zotero.DB = {
                        executeTransaction: async (fn) => {
                            stats.executeTransactionCalls += 1;
                            return await fn();
                        },
                    };
                }

                const IOUtils = {
                    read: async (p, options) => {
                        const buf = await fs.promises.readFile(p);
                        const maxBytes = options && options.maxBytes ? options.maxBytes : buf.length;
                        return new Uint8Array(buf.subarray(0, Math.min(maxBytes, buf.length)));
                    },
                    readUTF8: async (p) => fs.promises.readFile(p, "utf8"),
                    writeUTF8: async (p, data) => fs.promises.writeFile(p, data, "utf8"),
                    makeDirectory: async (p, opts) => fs.promises.mkdir(p, { recursive: true, mode: (opts && opts.permissions) || 0o700 }),
                    setPermissions: async (p, mode) => fs.promises.chmod(p, mode),
                    move: async (src, dst) => fs.promises.rename(src, dst),
                };

                const sandbox = {
                    Zotero,
                    IOUtils,
                    Services: { dirsvc: { get: () => makeNsIFile(fakeHome) } },
                    Ci: { nsIFile: {} },
                    crypto: crypto.webcrypto,
                    Map,
                    Set,
                    Uint8Array,
                    URL,
                    setTimeout,
                    clearTimeout,
                };

                vm.runInNewContext(bootstrapCode, sandbox, { filename: bootstrapPath });
                if (options.autoStartup !== false) {
                    sandbox.startup();
                }

                async function invokeEndpoint(route, payload, token) {
                    const EndpointCtor = endpoints[route];
                    assert(EndpointCtor, `Missing endpoint ${route}`);
                    assert.strictEqual(
                        EndpointCtor.prototype.init.length,
                        1,
                        `Expected single-parameter async init for ${route}`
                    );
                    const ep = new EndpointCtor();
                    const [status, _ct, body] = await ep.init({
                        method: "POST",
                        headers: {
                            host: "127.0.0.1:23119",
                            "content-type": "application/json",
                            "x-zotero-sync-token": token,
                        },
                        data: payload,
                    });
                    return { status, json: JSON.parse(body) };
                }

                return {
                    sandbox,
                    stats,
                    makeItem,
                    recognizedTransitions,
                    collectionsByKey,
                    invokeEndpoint,
                };
            }

            (async () => {
                // Ensure auth token is written once in fakeHome
                const seed = createHarness({ autoStartup: false });
                const token = await seed.sandbox.ensurePluginAuthToken();
                assert(token && token.length >= 32, "Expected auth token");

                // -----------------------------------------------------------------
                // Test 1: Batch recognize with recognized (shared parent), fallback
                // with collections, empty fallback title, missing keys, and
                // non-recognizable items.
                // -----------------------------------------------------------------
                {
                    const h = createHarness({ lookupDelayMs: 5 });
                    const sharedParent = h.makeItem({
                        id: 1001,
                        key: "PAR_SHARED",
                        title: "Shared Recognized Paper",
                        isAttachment: false,
                        isTopLevel: true,
                    });
                    const singleParent = h.makeItem({
                        id: 1002,
                        key: "PAR_SINGLE",
                        title: "Single Recognized Paper",
                        isAttachment: false,
                        isTopLevel: true,
                    });

                    // 12 recognizable items + 2 skipped (missing + non-recognizable)
                    const keys = ["MISS_1"];
                    for (let i = 0; i < 4; i++) {
                        const key = `REC_SHARED_${i}`;
                        h.makeItem({ id: 100 + i, key, title: `Rec ${i}`, attachmentFilename: `rec_${i}.pdf` });
                        h.recognizedTransitions.set(key, sharedParent);
                        keys.push(key);
                    }
                    keys.push("NOT_REC");
                    h.makeItem({ id: 150, key: "NOT_REC", title: "Note", recognizable: false });

                    h.makeItem({ id: 160, key: "REC_ONE", title: "Rec One", attachmentFilename: "one.pdf" });
                    h.recognizedTransitions.set("REC_ONE", singleParent);
                    keys.push("REC_ONE");

                    for (let i = 0; i < 4; i++) {
                        const key = `FB_${i}`;
                        h.makeItem({
                            id: 200 + i,
                            key,
                            title: `Copy of Fallback Doc ${i}.pdf`,
                            attachmentFilename: `Fallback Doc ${i}.pdf`,
                            collections: [10, 20 + i],
                        });
                        keys.push(key);
                    }

                    // Standalone attachment with empty title and filename -> must be skipped cleanly
                    h.makeItem({ id: 299, key: "FB_EMPTY", title: "PDF", attachmentFilename: "" });
                    keys.push("FB_EMPTY");
                    keys.push("MISS_2");

                    const res = await h.invokeEndpoint("/zoteroSyncRecognize/recognize", { itemKeys: keys }, token);
                    assert.strictEqual(res.status, 200);
                    assert.strictEqual(res.json.requested, keys.length);
                    assert.strictEqual(res.json.processed, 10); // 4 shared + 1 single + 4 fallback + 1 empty fallback
                    assert.strictEqual(res.json.skipped, 3);
                    assert.deepStrictEqual(res.json.details, [
                        { key: "MISS_1", reason: "not_found" },
                        { key: "NOT_REC", reason: "not_recognizable" },
                        { key: "MISS_2", reason: "not_found" },
                    ]);

                    // Order of createdParents must match input order
                    const expectedOrder = [
                        "REC_SHARED_0", "REC_SHARED_1", "REC_SHARED_2", "REC_SHARED_3",
                        "REC_ONE",
                        "FB_0", "FB_1", "FB_2", "FB_3",
                    ];
                    assert.deepStrictEqual(
                        res.json.createdParents.map((p) => p.attachmentKey),
                        expectedOrder
                    );
                    assert.strictEqual(res.json.createdParents[0].source, "recognized");
                    assert.strictEqual(res.json.createdParents[5].source, "fallback");
                    assert.strictEqual(res.json.createdParents[5].parentTitle, "Fallback Doc 0");

                    // Collections attached BEFORE parent save (no second parent save!)
                    assert.strictEqual(h.stats.parentCollectionsAtSave.length, 4);
                    for (let i = 0; i < 4; i++) {
                        assert.deepStrictEqual(h.stats.parentCollectionsAtSave[i].collections, [10, 20 + i]);
                    }

                    // Lookup & transaction counts:
                    // 13 requested keys + 10 refreshed attachments = 23 getByLibraryAndKeyAsync calls
                    assert.strictEqual(h.stats.getByLibraryAndKeyAsync, 13 + 10);
                    // Exactly 1 batch getAsync call for the 2 unique recognized parent IDs
                    assert.strictEqual(h.stats.getAsyncCalls.length, 1);
                    assert.deepStrictEqual(h.stats.getAsyncCalls[0], [1001, 1002]);
                    // All 4 fallback parents + 4 attachment links inside 1 transaction, 0 saveTx
                    assert.strictEqual(h.stats.executeTransactionCalls, 1);
                    assert.strictEqual(h.stats.saveTxCalls, 0);
                    assert.strictEqual(h.stats.saveCalls, 8);
                    // Concurrency > 1 and bounded by LOOKUP_CONCURRENCY (8)
                    assert(h.stats.maxConcurrentLookups > 1, `Expected concurrency > 1, got ${h.stats.maxConcurrentLookups}`);
                    assert(h.stats.maxConcurrentLookups <= 8, `Expected concurrency <= 8, got ${h.stats.maxConcurrentLookups}`);

                    // revealItems deduplicates shared parent 1001 -> [1001, 1002, fb0, fb1, fb2, fb3]
                    assert.strictEqual(h.stats.revealSelectItemsCalls.length, 1);
                    const revealedIDs = h.stats.revealSelectItemsCalls[0];
                    assert.strictEqual(revealedIDs.length, 6);
                    assert.strictEqual(new Set(revealedIDs).size, 6);
                    assert.strictEqual(revealedIDs[0], 1001);
                    assert.strictEqual(revealedIDs[1], 1002);
                }

                // -----------------------------------------------------------------
                // Test 2: Fallback when executeTransaction and save() are missing
                // -----------------------------------------------------------------
                {
                    const h = createHarness({
                        supportExecuteTransaction: false,
                        supportSave: false,
                        lookupDelayMs: 1,
                    });
                    h.makeItem({
                        id: 301,
                        key: "LEGACY_FB_1",
                        title: "Legacy One.pdf",
                        collections: [77],
                    });
                    h.makeItem({
                        id: 302,
                        key: "LEGACY_FB_2",
                        title: "Legacy Two.pdf",
                        collections: [88],
                    });

                    const res = await h.invokeEndpoint(
                        "/zoteroSyncRecognize/recognize",
                        { itemKeys: ["LEGACY_FB_1", "LEGACY_FB_2"] },
                        token
                    );
                    assert.strictEqual(res.status, 200);
                    assert.strictEqual(res.json.fallbackParents, 2);
                    assert.strictEqual(h.stats.executeTransactionCalls, 0);
                    // 2 saveTx per fallback item (parent with collections + attachment), NOT 3!
                    assert.strictEqual(h.stats.saveTxCalls, 4);
                    assert.deepStrictEqual(h.stats.parentCollectionsAtSave[0].collections, [77]);
                    assert.deepStrictEqual(h.stats.parentCollectionsAtSave[1].collections, [88]);
                }

                // -----------------------------------------------------------------
                // Test 3: Fallback when Zotero.Items.getAsync does not accept arrays
                // (both returning null and throwing an error)
                // -----------------------------------------------------------------
                for (const throwOnArrayGetAsync of [false, true]) {
                    const h = createHarness({
                        supportArrayGetAsync: false,
                        throwOnArrayGetAsync,
                        lookupDelayMs: 2,
                    });
                    const p1 = h.makeItem({ id: 401, key: "P401", title: "Parent 401", isAttachment: false });
                    const p2 = h.makeItem({ id: 402, key: "P402", title: "Parent 402", isAttachment: false });
                    h.makeItem({ id: 411, key: "A411", title: "A411" });
                    h.makeItem({ id: 412, key: "A412", title: "A412" });
                    h.recognizedTransitions.set("A411", p1);
                    h.recognizedTransitions.set("A412", p2);

                    const res = await h.invokeEndpoint(
                        "/zoteroSyncRecognize/recognize",
                        { itemKeys: ["A411", "A412"] },
                        token
                    );
                    assert.strictEqual(res.status, 200);
                    assert.deepStrictEqual(
                        res.json.createdParents.map((p) => p.parentKey),
                        ["P401", "P402"]
                    );
                    // 1 failed/null array attempt + 2 individual fallback getAsync calls
                    assert.strictEqual(h.stats.getAsyncCalls.length, 3);
                    assert.deepStrictEqual(h.stats.getAsyncCalls[0], [401, 402]);
                    assert.deepStrictEqual(h.stats.getAsyncCalls.slice(1).sort(), [401, 402]);
                }

                // -----------------------------------------------------------------
                // Test 4: Sync getByLibraryAndKey fallback still awaits getAsync(item.id)
                // -----------------------------------------------------------------
                {
                    const h = createHarness({ supportAsyncKeyLookup: false, lookupDelayMs: 0 });
                    const att = h.makeItem({ id: 501, key: "SYNC_KEY", title: "Sync Item" });
                    const loaded = await h.sandbox.getItemByLibraryAndKey(1, "SYNC_KEY");
                    assert.strictEqual(loaded.id, att.id);
                    assert.strictEqual(h.stats.getByLibraryAndKeySync, 1);
                    assert.deepStrictEqual(h.stats.getAsyncCalls, [501]);
                }

                // -----------------------------------------------------------------
                // Test 5: importAttachment and discardStandaloneAttachment
                // -----------------------------------------------------------------
                {
                    const h = createHarness({ lookupDelayMs: 1 });
                    const stagingDir = path.join(fakeHome, ".cache", "zotero_sync_webdav", "logs", "desktop-import-staging");
                    await fs.promises.mkdir(stagingDir, { recursive: true });
                    const stagedPdf = path.join(stagingDir, "Imported Study.pdf");
                    await fs.promises.writeFile(stagedPdf, "%PDF-1.4");

                    h.collectionsByKey.set("1:COL_1", { id: 901, key: "COL_1" });

                    const impRes = await h.invokeEndpoint(
                        "/zoteroSyncRecognize/import",
                        {
                            filePath: stagedPdf,
                            collectionKey: "COL_1",
                            title: "Imported Study.pdf",
                            autoRecognize: true,
                        },
                        token
                    );
                    assert.strictEqual(impRes.status, 200);
                    assert.strictEqual(impRes.json.fallbackPending, false);
                    assert.strictEqual(impRes.json.fallbackParents.length, 1);
                    assert.strictEqual(impRes.json.parentTitle, "Imported Study");
                    assert.strictEqual(h.stats.executeTransactionCalls, 1);
                    assert.strictEqual(h.stats.saveTxCalls, 0);
                    assert.strictEqual(h.stats.getAsyncCalls.length, 0);
                    assert.deepStrictEqual(h.stats.parentCollectionsAtSave[0].collections, [901]);

                    // Discard standalone attachment
                    h.makeItem({ id: 601, key: "DISCARD_ME", title: "Temp", isAttachment: true, isTopLevel: true });
                    const discRes = await h.invokeEndpoint(
                        "/zoteroSyncRecognize/discard",
                        { itemKey: "DISCARD_ME" },
                        token
                    );
                    assert.strictEqual(discRes.status, 200);
                    assert.deepStrictEqual(discRes.json, { discarded: "DISCARD_ME" });
                    assert.strictEqual(h.stats.getAsyncCalls.length, 0);
                }

                console.log("ALL_RECOGNIZER_BATCHING_TESTS_OK");
            })().catch((err) => {
                console.error(err && err.stack ? err.stack : err);
                process.exit(1);
            });
            """
        )

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                ["node", "-e", harness_script, str(bootstrap_path), tmp],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Node harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertIn("ALL_RECOGNIZER_BATCHING_TESTS_OK", proc.stdout)

    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js unit tests")
    def test_preserves_original_title_over_institutional_recognition(self):
        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_path = repo_root / "zotero_sync_recognizer" / "bootstrap.js"

        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const crypto = require("crypto");
            const fs = require("fs");
            const path = require("path");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            const fakeHome = process.argv[2];
            const bootstrapCode = fs.readFileSync(bootstrapPath, "utf8");

            function makeNsIFile(initialPath) {
                let currentPath = initialPath;
                return {
                    get path() { return currentPath; },
                    get leafName() { return path.basename(currentPath); },
                    get parent() {
                        const parentPath = path.dirname(currentPath);
                        return parentPath === currentPath ? null : makeNsIFile(parentPath);
                    },
                    exists() { try { fs.statSync(currentPath); return true; } catch (_e) { return false; } },
                    isSymlink() { try { return fs.lstatSync(currentPath).isSymbolicLink(); } catch (_e) { return false; } },
                    isFile() { try { return fs.statSync(currentPath).isFile(); } catch (_e) { return false; } },
                    isDirectory() { try { return fs.statSync(currentPath).isDirectory(); } catch (_e) { return false; } },
                    normalize() { currentPath = fs.realpathSync(currentPath); },
                };
            }

            function createHarness() {
                const itemsByKey = new Map();
                const itemsByID = new Map();
                const endpoints = {};
                const renameCalls = [];
                let nextID = 8000;

                function makeItem({
                    id,
                    key,
                    title = "",
                    attachmentFilename = "",
                    isAttachment = true,
                    isTopLevel = true,
                    parentID = null,
                    fields = {},
                }) {
                    const itemFields = { title, ...fields };
                    const item = {
                        id,
                        key,
                        libraryID: 1,
                        attachmentFilename,
                        parentID,
                        parentItemID: parentID,
                        _isAttachment: isAttachment,
                        _isTopLevel: isTopLevel,
                        getField(k) { return itemFields[k] || ""; },
                        setField(k, v) { itemFields[k] = v; },
                        isAttachment() { return this._isAttachment; },
                        isTopLevelItem() { return this._isTopLevel; },
                        getCollections() { return []; },
                        addToCollection() {},
                        async renameAttachmentFile(newName) {
                            renameCalls.push({ key: this.key, from: this.attachmentFilename, to: newName });
                            this.attachmentFilename = newName;
                            return true;
                        },
                        async save() {},
                        async saveTx() {},
                    };
                    itemsByKey.set(`1:${key}`, item);
                    itemsByID.set(id, item);
                    return item;
                }

                const recognitionBehavior = new Map();

                const Zotero = {
                    debug() {},
                    logError(err) { throw err; },
                    getMainWindows: () => [],
                    Libraries: { userLibraryID: 1 },
                    Server: { Endpoints: endpoints },
                    DB: {
                        executeTransaction: async (fn) => fn(),
                    },
                    File: {
                        pathToFile(filePath) { return makeNsIFile(filePath); },
                        async getContentsAsync(filePath) { return fs.promises.readFile(filePath, "utf8"); },
                    },
                    Items: {
                        getByLibraryAndKeyAsync: async (lib, key) => itemsByKey.get(`${lib}:${key}`) || null,
                        getAsync: async (ids) => Array.isArray(ids)
                            ? ids.map((id) => itemsByID.get(id)).filter(Boolean)
                            : (itemsByID.get(ids) || null),
                    },
                    Collections: {
                        getByLibraryAndKeyAsync: async () => null,
                    },
                    Attachments: {
                        importFromFile: async (opts) => {
                            const id = nextID++;
                            const key = "IMP_" + id;
                            const filename = path.basename(opts.file);
                            return makeItem({
                                id,
                                key,
                                title: opts.title || filename,
                                attachmentFilename: filename,
                                isAttachment: true,
                                isTopLevel: true,
                            });
                        },
                    },
                    RecognizeDocument: {
                        canRecognize: () => true,
                        recognizeItems: async (items) => {
                            for (const item of items) {
                                const spec = recognitionBehavior.get(item.key) || recognitionBehavior.get(item.attachmentFilename);
                                if (!spec) continue;
                                const parent = makeItem({
                                    id: nextID++,
                                    key: spec.parentKey,
                                    title: spec.recognizedTitle,
                                    isAttachment: false,
                                    isTopLevel: true,
                                    fields: spec.fields || {},
                                });
                                item.parentID = parent.id;
                                item.parentItemID = parent.id;
                                item._isTopLevel = false;
                                if (spec.renamedAttachmentTo) {
                                    item.attachmentFilename = spec.renamedAttachmentTo;
                                    item.setField("title", spec.renamedAttachmentTo);
                                }
                            }
                        },
                    },
                    Item: function (itemType) {
                        this.itemType = itemType;
                        this.id = nextID++;
                        this.key = "FB_" + this.id;
                        this.libraryID = 1;
                        this._fields = {};
                        this.setField = (k, v) => { this._fields[k] = v; };
                        this.getField = (k) => this._fields[k] || "";
                        this.addToCollection = () => {};
                        this.save = async () => {
                            itemsByKey.set(`1:${this.key}`, this);
                            itemsByID.set(this.id, this);
                        };
                        this.saveTx = this.save;
                    },
                };

                const IOUtils = {
                    readUTF8: async (p) => fs.promises.readFile(p, "utf8"),
                    writeUTF8: async (p, data) => fs.promises.writeFile(p, data, "utf8"),
                    makeDirectory: async (p, opts) => fs.promises.mkdir(p, { recursive: true, mode: (opts && opts.permissions) || 0o700 }),
                    setPermissions: async (p, mode) => fs.promises.chmod(p, mode),
                    move: async (src, dst) => fs.promises.rename(src, dst),
                    read: async (p, opts) => {
                        const buf = await fs.promises.readFile(p);
                        const len = opts && opts.maxBytes ? Math.min(opts.maxBytes, buf.length) : buf.length;
                        return new Uint8Array(buf.subarray(0, len));
                    },
                };

                const sandbox = {
                    Zotero,
                    IOUtils,
                    Services: { dirsvc: { get: () => ({ path: fakeHome }) } },
                    Ci: { nsIFile: {} },
                    crypto: crypto.webcrypto,
                    Map,
                    Set,
                    Uint8Array,
                };
                const tokenDir = path.join(fakeHome, ".config", "zotero_sync_webdav");
                fs.mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
                const fixedToken = "b".repeat(64);
                fs.writeFileSync(path.join(tokenDir, "plugin_auth_token"), fixedToken + "\\n", { mode: 0o600 });

                vm.runInNewContext(bootstrapCode, sandbox, { filename: bootstrapPath });
                sandbox.startup();

                async function invoke(endpointPath, body, token) {
                    const EndpointCtor = endpoints[endpointPath];
                    const ep = new EndpointCtor();
                    const [status, _ct, raw] = await ep.init({
                        method: "POST",
                        headers: {
                            host: "127.0.0.1:23119",
                            "content-type": "application/json",
                            "x-zotero-sync-token": token,
                        },
                        data: JSON.stringify(body),
                    });
                    return { status, json: JSON.parse(raw) };
                }

                return { sandbox, itemsByKey, recognitionBehavior, renameCalls, makeItem, invoke };
            }

            (async () => {
                const h = createHarness();
                const token = await h.sandbox.readPluginAuthToken();
                const stagingDir = path.join(fakeHome, ".cache", "zotero_sync_webdav", "logs", "desktop-import-staging");
                await fs.promises.mkdir(stagingDir, { recursive: true });

                // Case 1: /import restores original title and attachment filename when Zotero scrapes university header
                const pdf1 = path.join(stagingDir, "Imagens sobre a fase adulta na velhice - versão PDF enviada ao grupo em 15-12-2026.pdf");
                await fs.promises.writeFile(pdf1, "%PDF-1.4");
                h.recognitionBehavior.set(path.basename(pdf1), {
                    parentKey: "PAR_UNEB",
                    recognizedTitle: "UNIVERSIDADE DO ESTADO DA BAHIA BACHARELADO EM PSICOLOGIA",
                    renamedAttachmentTo: "UNIVERSIDADE DO ESTADO DA BAHIA BACHARELADO EM PSICOLOGIA - Reis_Oliveira 2026.pdf",
                    fields: { libraryCatalog: "Zotero" },
                });
                const res1 = await h.invoke("/zoteroSyncRecognize/import", { filePath: pdf1, autoRecognize: true }, token);
                assert.strictEqual(res1.status, 200);
                assert.strictEqual(res1.json.parentTitle, "Imagens sobre a fase adulta na velhice - versão PDF enviada ao grupo em 15-12-2026");
                assert.strictEqual(res1.json.attachmentFilename, path.basename(pdf1));
                assert.strictEqual(h.itemsByKey.get("1:PAR_UNEB").getField("title"), "Imagens sobre a fase adulta na velhice - versão PDF enviada ao grupo em 15-12-2026");

                // Case 2: /recognize restores original title for standalone attachment
                h.makeItem({
                    id: 901,
                    key: "ATT_UNEB",
                    title: "Trabalho sobre envelhecimento.pdf",
                    attachmentFilename: "Trabalho sobre envelhecimento.pdf",
                });
                h.recognitionBehavior.set("ATT_UNEB", {
                    parentKey: "PAR_REC_UNEB",
                    recognizedTitle: "PROGRAMA DE PÓS-GRADUAÇÃO EM EDUCAÇÃO",
                    renamedAttachmentTo: "PROGRAMA DE PÓS-GRADUAÇÃO EM EDUCAÇÃO - Silva 2025.pdf",
                    fields: { libraryCatalog: "Zotero" },
                });
                const res2 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_UNEB"] }, token);
                assert.strictEqual(res2.status, 200);
                assert.strictEqual(res2.json.createdParents[0].parentTitle, "Trabalho sobre envelhecimento");
                assert.strictEqual(h.itemsByKey.get("1:ATT_UNEB").attachmentFilename, "Trabalho sobre envelhecimento.pdf");

                // Case 3: Strong DOI / catalog metadata keeps recognized title even if starting with institutional words
                h.makeItem({
                    id: 902,
                    key: "ATT_DOI",
                    title: "arquivo_qualquer.pdf",
                    attachmentFilename: "arquivo_qualquer.pdf",
                });
                h.recognitionBehavior.set("ATT_DOI", {
                    parentKey: "PAR_DOI",
                    recognizedTitle: "Universidade Federal da Bahia",
                    fields: { libraryCatalog: "DOI.org (Crossref)", DOI: "10.1234/example" },
                });
                const res3 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_DOI"] }, token);
                assert.strictEqual(res3.status, 200);
                assert.strictEqual(res3.json.createdParents[0].parentTitle, "Universidade Federal da Bahia");

                // Case 4: Real topic title with colon is NOT treated as an institutional header
                h.makeItem({
                    id: 903,
                    key: "ATT_COLON",
                    title: "meu_resumo.pdf",
                    attachmentFilename: "meu_resumo.pdf",
                });
                h.recognitionBehavior.set("ATT_COLON", {
                    parentKey: "PAR_COLON",
                    recognizedTitle: "Universidade Federal da Bahia: história e memória",
                    fields: { libraryCatalog: "Zotero" },
                });
                const res4 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_COLON"] }, token);
                assert.strictEqual(res4.status, 200);
                assert.strictEqual(res4.json.createdParents[0].parentTitle, "Universidade Federal da Bahia: história e memória");

                // Case 5: Generic original filename (scan001.pdf) does NOT override recognized title
                h.makeItem({
                    id: 904,
                    key: "ATT_GENERIC",
                    title: "PDF",
                    attachmentFilename: "scan001.pdf",
                });
                h.recognitionBehavior.set("ATT_GENERIC", {
                    parentKey: "PAR_GENERIC",
                    recognizedTitle: "UNIVERSIDADE DO ESTADO DA BAHIA",
                    fields: { libraryCatalog: "Zotero" },
                });
                const res5 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_GENERIC"] }, token);
                assert.strictEqual(res5.status, 200);
                assert.strictEqual(res5.json.createdParents[0].parentTitle, "UNIVERSIDADE DO ESTADO DA BAHIA");

                // Case 6: Colophon / docente header with colon IS treated as non-title header
                h.makeItem({
                    id: 905,
                    key: "ATT_COLOPHON",
                    title: "Antropologia para administradores.pdf",
                    attachmentFilename: "Antropologia para administradores.pdf",
                });
                h.recognitionBehavior.set("ATT_COLOPHON", {
                    parentKey: "PAR_COLOPHON",
                    recognizedTitle: "Direitos reservados desta edição: Universidade Federal do Rio Grande do Sul",
                    fields: { libraryCatalog: "Zotero" },
                });
                const res6 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_COLOPHON"] }, token);
                assert.strictEqual(res6.status, 200);
                assert.strictEqual(res6.json.createdParents[0].parentTitle, "Antropologia para administradores");

                console.log("ALL_INSTITUTIONAL_TITLE_TESTS_OK");
            })().catch((err) => {
                console.error(err && err.stack ? err.stack : err);
                process.exit(1);
            });
            """
        )

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                ["node", "-e", harness_script, str(bootstrap_path), tmp],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Node harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertIn("ALL_INSTITUTIONAL_TITLE_TESTS_OK", proc.stdout)

    def test_rerecognize_fallback_attachments_success_rollback_and_skip(self):
        bootstrap_path = Path(__file__).resolve().parent.parent / "zotero_sync_recognizer" / "bootstrap.js"
        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const fs = require("fs");
            const path = require("path");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            const fakeHome = process.argv[2];
            const bootstrapCode = fs.readFileSync(bootstrapPath, "utf8");

            function createHarness() {
                const itemsByKey = new Map();
                const itemsByID = new Map();
                const endpoints = {};
                let nextID = 9000;

                function makeItem({
                    id,
                    key,
                    itemType = "document",
                    title = "",
                    isAttachment = false,
                    parentID = null,
                    fields = {},
                    creators = [],
                    collections = [],
                    tags = [],
                    notes = [],
                    attachments = null,
                }) {
                    const itemFields = { title, ...fields };
                    const itemCollections = collections.slice();
                    const itemTags = tags.slice();
                    const item = {
                        id,
                        key,
                        itemType,
                        libraryID: 1,
                        parentID,
                        parentItemID: parentID,
                        deleted: false,
                        _isAttachment: isAttachment,
                        getField(k) { return itemFields[k] || ""; },
                        setField(k, v) { itemFields[k] = v; },
                        isAttachment() { return this._isAttachment; },
                        getCreators() { return creators.slice(); },
                        getCollections() { return itemCollections.slice(); },
                        addToCollection(cid) { if (!itemCollections.includes(cid)) itemCollections.push(cid); },
                        getTags() { return itemTags.slice(); },
                        addTag(tag, type) { itemTags.push(type !== undefined ? { tag, type } : { tag }); },
                        getNotes() { return notes.slice(); },
                        getAttachments() {
                            if (attachments !== null) return attachments.slice();
                            return Array.from(itemsByID.values())
                                .filter((it) => it._isAttachment && (it.parentItemID === this.id || it.parentID === this.id))
                                .map((it) => it.id);
                        },
                        async saveTx() {
                            itemsByKey.set(`1:${this.key}`, this);
                            itemsByID.set(this.id, this);
                        },
                    };
                    itemsByKey.set(`1:${key}`, item);
                    itemsByID.set(id, item);
                    return item;
                }

                const recognitionBehavior = new Map();
                const Zotero = {
                    debug() {},
                    logError(err) { throw err; },
                    getMainWindows: () => [],
                    Libraries: { userLibraryID: 1 },
                    Server: { Endpoints: endpoints },
                    Items: {
                        getByLibraryAndKeyAsync: async (lib, key) => itemsByKey.get(`${lib}:${key}`) || null,
                        getAsync: async (id) => itemsByID.get(id) || null,
                    },
                    RecognizeDocument: {
                        canRecognize: () => true,
                        recognizeItems: async (items) => {
                            for (const item of items) {
                                const spec = recognitionBehavior.get(item.key);
                                if (!spec) continue;
                                const newParent = makeItem({
                                    id: nextID++,
                                    key: spec.parentKey,
                                    itemType: spec.itemType || "document",
                                    title: spec.title || "",
                                    fields: spec.fields || {},
                                    creators: spec.creators || [],
                                });
                                item.parentID = newParent.id;
                                item.parentItemID = newParent.id;
                            }
                        },
                    },
                };

                const IOUtils = {
                    readUTF8: async (p) => fs.promises.readFile(p, "utf8"),
                    writeUTF8: async (p, data) => fs.promises.writeFile(p, data, "utf8"),
                    makeDirectory: async (p, opts) => fs.promises.mkdir(p, { recursive: true, mode: (opts && opts.permissions) || 0o700 }),
                    setPermissions: async (p, mode) => fs.promises.chmod(p, mode),
                };

                const Services = {
                    dirsvc: { get: () => ({ path: fakeHome }) },
                };

                const ctx = vm.createContext({
                    Zotero,
                    IOUtils,
                    Services,
                    Ci: { nsIFile: {} },
                    PathUtils: { join: (...parts) => path.join(...parts), parent: (p) => path.dirname(p) },
                    setTimeout,
                    clearTimeout,
                    console,
                    Map,
                    Set,
                    Array,
                    Object,
                    JSON,
                    String,
                    Number,
                    Boolean,
                    Date,
                    Math,
                    RegExp,
                    Promise,
                    Error,
                });
                vm.runInContext(bootstrapCode, ctx, { filename: bootstrapPath });
                ctx.startup();

                async function invoke(endpointPath, body, token) {
                    const EndpointCtor = endpoints[endpointPath];
                    assert(EndpointCtor, `Missing endpoint ${endpointPath}`);
                    const ep = new EndpointCtor();
                    const [status, _contentType, respBody] = await ep.init({
                        headers: {
                            host: "127.0.0.1:23119",
                            "content-type": "application/json",
                            "x-zotero-sync-token": token,
                        },
                        data: body,
                    });
                    return { status, json: JSON.parse(respBody) };
                }

                return { makeItem, recognitionBehavior, itemsByKey, invoke };
            }

            (async () => {
                const tokenDir = path.join(fakeHome, ".config", "zotero_sync_webdav");
                fs.mkdirSync(tokenDir, { recursive: true });
                const token = "test-token-rerecognize";
                fs.writeFileSync(path.join(tokenDir, "plugin_auth_token"), token, "utf8");

                const h = createHarness();

                // Case 1: Fallback document recognized as journalArticle with DOI/creator -> copies collections/tags & trashes old parent
                const old1 = h.makeItem({
                    id: 100,
                    key: "OLD_FB1",
                    itemType: "document",
                    title: "scan_ocr",
                    collections: ["COL_A"],
                    tags: [{ tag: "user-tag", type: 0 }, { tag: "zotero-sync: revisar titulo", type: 0 }],
                });
                const att1 = h.makeItem({
                    id: 101,
                    key: "ATT_FB1",
                    isAttachment: true,
                    parentID: old1.id,
                    title: "scan_ocr.pdf",
                });
                h.recognitionBehavior.set("ATT_FB1", {
                    parentKey: "NEW_ART1",
                    itemType: "journalArticle",
                    title: "Real Article Title",
                    fields: { DOI: "10.1234/real", libraryCatalog: "DOI.org (Crossref)" },
                    creators: [{ firstName: "Ana", lastName: "Silva" }],
                });

                const res1 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_FB1"], reRecognize: true }, token);
                assert.strictEqual(res1.status, 200);
                assert.strictEqual(res1.json.createdParents.length, 1);
                assert.strictEqual(res1.json.createdParents[0].source, "rerecognized");
                assert.strictEqual(res1.json.createdParents[0].parentKey, "NEW_ART1");
                assert.strictEqual(old1.deleted, true);
                const new1 = h.itemsByKey.get("1:NEW_ART1");
                assert.deepStrictEqual(new1.getCollections(), ["COL_A"]);
                assert.deepStrictEqual(new1.getTags().map((t) => t.tag), ["user-tag"]);
                assert.strictEqual(att1.parentID, new1.id);

                // Case 2: Fallback document where recognition yields nothing better -> rollback cleanly
                const old2 = h.makeItem({
                    id: 200,
                    key: "OLD_FB2",
                    itemType: "document",
                    title: "chapter_ocr",
                });
                const att2 = h.makeItem({
                    id: 201,
                    key: "ATT_FB2",
                    isAttachment: true,
                    parentID: old2.id,
                    title: "chapter_ocr.pdf",
                });
                h.recognitionBehavior.set("ATT_FB2", {
                    parentKey: "WEAK_NEW2",
                    itemType: "document",
                    title: "chapter_ocr",
                });

                const res2 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_FB2"], reRecognize: true }, token);
                assert.strictEqual(res2.status, 200);
                assert.strictEqual(res2.json.createdParents.length, 0);
                assert.strictEqual(res2.json.details[0].reason, "no_better_metadata");
                assert.strictEqual(old2.deleted, false);
                assert.strictEqual(att2.parentID, old2.id);
                assert.strictEqual(h.itemsByKey.get("1:WEAK_NEW2").deleted, true);

                // Case 3: Non-fallback parent (book with ISBN) -> skipped
                const book3 = h.makeItem({
                    id: 300,
                    key: "BOOK_3",
                    itemType: "book",
                    title: "Pós-Verdade",
                    fields: { ISBN: "978-85-9581-017-4" },
                });
                h.makeItem({
                    id: 301,
                    key: "ATT_3",
                    isAttachment: true,
                    parentID: book3.id,
                    title: "Pós-Verdade.pdf",
                });
                const res3 = await h.invoke("/zoteroSyncRecognize/recognize", { itemKeys: ["ATT_3"], reRecognize: true }, token);
                assert.strictEqual(res3.status, 200);
                assert.strictEqual(res3.json.details[0].reason, "parent_not_fallback");
                assert.strictEqual(book3.deleted, false);

                console.log("ALL_RERECOGNIZE_TESTS_OK");
            })().catch((err) => {
                console.error(err && err.stack ? err.stack : err);
                process.exit(1);
            });
            """
        )

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                ["node", "-e", harness_script, str(bootstrap_path), tmp],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Node harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertIn("ALL_RERECOGNIZE_TESTS_OK", proc.stdout)

    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js unit tests")
    def test_rerecognize_fallback_attachments_batching_error_isolation_and_latency(self):
        bootstrap_path = Path(__file__).resolve().parent.parent / "zotero_sync_recognizer" / "bootstrap.js"
        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const fs = require("fs");
            const path = require("path");
            const { performance } = require("perf_hooks");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            const fakeHome = process.argv[2];
            const bootstrapCode = fs.readFileSync(bootstrapPath, "utf8");

            function delay(ms) {
                return ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve();
            }

            function createHarness({ dbDelayMs = 0, recognizeDelayMs = 0 } = {}) {
                const itemsByKey = new Map();
                const itemsByID = new Map();
                const endpoints = {};
                let nextID = 9000;

                const stats = {
                    getAsyncCalls: [],
                    recognizeItemsCalls: [],
                    executeTransactionCalls: 0,
                    saveCalls: [],
                    saveTxCalls: [],
                    txSaveBatches: [],
                };
                let currentTxSaves = null;

                function makeItem({
                    id,
                    key,
                    itemType = "document",
                    title = "",
                    isAttachment = false,
                    parentID = null,
                    fields = {},
                    creators = [],
                    collections = [],
                    tags = [],
                    notes = [],
                    attachments = null,
                }) {
                    const itemFields = { title, ...fields };
                    const itemCollections = collections.slice();
                    const itemTags = tags.slice();
                    const item = {
                        id,
                        key,
                        itemType,
                        libraryID: 1,
                        parentID,
                        parentItemID: parentID,
                        deleted: false,
                        _isAttachment: isAttachment,
                        getField(k) { return itemFields[k] || ""; },
                        setField(k, v) { itemFields[k] = v; },
                        isAttachment() { return this._isAttachment; },
                        getCreators() { return creators.slice(); },
                        getCollections() { return itemCollections.slice(); },
                        addToCollection(cid) { if (!itemCollections.includes(cid)) itemCollections.push(cid); },
                        getTags() { return itemTags.slice(); },
                        addTag(tag, type) { itemTags.push(type !== undefined ? { tag, type } : { tag }); },
                        getNotes() { return notes.slice(); },
                        getAttachments() {
                            if (attachments !== null) return attachments.slice();
                            return Array.from(itemsByID.values())
                                .filter((it) => it._isAttachment && (it.parentItemID === this.id || it.parentID === this.id))
                                .map((it) => it.id);
                        },
                        async save() {
                            stats.saveCalls.push(this.key);
                            if (currentTxSaves) {
                                currentTxSaves.push(this.key);
                            }
                            itemsByKey.set(`1:${this.key}`, this);
                            itemsByID.set(this.id, this);
                        },
                        async saveTx() {
                            await delay(dbDelayMs);
                            stats.saveTxCalls.push(this.key);
                            itemsByKey.set(`1:${this.key}`, this);
                            itemsByID.set(this.id, this);
                        },
                    };
                    itemsByKey.set(`1:${key}`, item);
                    itemsByID.set(id, item);
                    return item;
                }

                const recognitionBehavior = new Map();
                const Zotero = {
                    debug() {},
                    logError(err) { throw err; },
                    getMainWindows: () => [],
                    Libraries: { userLibraryID: 1 },
                    Server: { Endpoints: endpoints },
                    DB: {
                        executeTransaction: async (fn) => {
                            await delay(dbDelayMs);
                            stats.executeTransactionCalls += 1;
                            const batch = [];
                            currentTxSaves = batch;
                            try {
                                await fn();
                            }
                            finally {
                                currentTxSaves = null;
                                stats.txSaveBatches.push(batch);
                            }
                        },
                    },
                    Items: {
                        getByLibraryAndKeyAsync: async (lib, key) => itemsByKey.get(`${lib}:${key}`) || null,
                        getAsync: async (idOrIds) => {
                            await delay(dbDelayMs);
                            stats.getAsyncCalls.push(Array.isArray(idOrIds) ? Array.from(idOrIds) : idOrIds);
                            if (Array.isArray(idOrIds)) {
                                return idOrIds.map((id) => itemsByID.get(id)).filter(Boolean);
                            }
                            return itemsByID.get(idOrIds) || null;
                        },
                    },
                    RecognizeDocument: {
                        canRecognize: () => true,
                        recognizeItems: async (items) => {
                            await delay(recognizeDelayMs);
                            stats.recognizeItemsCalls.push(Array.from(items, (it) => it.key));
                            for (const item of items) {
                                const spec = recognitionBehavior.get(item.key);
                                if (!spec) continue;
                                if (spec.throwError) {
                                    throw new Error(spec.throwError);
                                }
                                if (spec.reuseParentID) {
                                    item.parentID = spec.reuseParentID;
                                    item.parentItemID = spec.reuseParentID;
                                    continue;
                                }
                                const newParent = makeItem({
                                    id: nextID++,
                                    key: spec.parentKey,
                                    itemType: spec.itemType || "document",
                                    title: spec.title || "",
                                    fields: spec.fields || {},
                                    creators: spec.creators || [],
                                });
                                item.parentID = newParent.id;
                                item.parentItemID = newParent.id;
                            }
                        },
                    },
                };

                const IOUtils = {
                    readUTF8: async (p) => fs.promises.readFile(p, "utf8"),
                    writeUTF8: async (p, data) => fs.promises.writeFile(p, data, "utf8"),
                    makeDirectory: async (p, opts) => fs.promises.mkdir(p, { recursive: true, mode: (opts && opts.permissions) || 0o700 }),
                    setPermissions: async (p, mode) => fs.promises.chmod(p, mode),
                };

                const Services = {
                    dirsvc: { get: () => ({ path: fakeHome }) },
                };

                const ctx = vm.createContext({
                    Zotero,
                    IOUtils,
                    Services,
                    Ci: { nsIFile: {} },
                    PathUtils: { join: (...parts) => path.join(...parts), parent: (p) => path.dirname(p) },
                    setTimeout,
                    clearTimeout,
                    console,
                    Map,
                    Set,
                    Array,
                    Object,
                    JSON,
                    String,
                    Number,
                    Boolean,
                    Date,
                    Math,
                    RegExp,
                    Promise,
                    Error,
                });
                vm.runInContext(bootstrapCode, ctx, { filename: bootstrapPath });
                ctx.startup();

                async function invoke(endpointPath, body, token) {
                    const EndpointCtor = endpoints[endpointPath];
                    assert(EndpointCtor, `Missing endpoint ${endpointPath}`);
                    const ep = new EndpointCtor();
                    const [status, _contentType, respBody] = await ep.init({
                        headers: {
                            host: "127.0.0.1:23119",
                            "content-type": "application/json",
                            "x-zotero-sync-token": token,
                        },
                        data: body,
                    });
                    return { status, json: JSON.parse(respBody) };
                }

                return { makeItem, recognitionBehavior, itemsByKey, invoke, stats };
            }

            (async () => {
                const tokenDir = path.join(fakeHome, ".config", "zotero_sync_webdav");
                fs.mkdirSync(tokenDir, { recursive: true });
                const token = "test-token-rerecognize-batch";
                fs.writeFileSync(path.join(tokenDir, "plugin_auth_token"), token, "utf8");

                // 1. Multi-attachment mixed batch: rollback, skips, promotion (normal + institutional header), same-parent rollback
                const h1 = createHarness();

                const oldRb = h1.makeItem({ id: 100, key: "OLD_RB", itemType: "document", title: "weak_scan" });
                const attRb = h1.makeItem({ id: 101, key: "ATT_RB", isAttachment: true, parentID: oldRb.id, title: "weak_scan.pdf" });
                h1.recognitionBehavior.set("ATT_RB", { parentKey: "WEAK_NEW", itemType: "document", title: "weak_scan" });

                h1.makeItem({ id: 102, key: "DOC_ONLY", itemType: "document", title: "Not an attachment" });
                h1.makeItem({ id: 103, key: "ATT_ORPHAN", isAttachment: true, parentID: null, title: "orphan.pdf" });

                const book = h1.makeItem({ id: 104, key: "BOOK_NONFB", itemType: "book", title: "Real Book", fields: { ISBN: "978-0-12-345678-9" } });
                h1.makeItem({ id: 105, key: "ATT_NONFB", isAttachment: true, parentID: book.id, title: "Real Book.pdf" });

                const oldP1 = h1.makeItem({
                    id: 106,
                    key: "OLD_P1",
                    itemType: "document",
                    title: "scan1",
                    collections: ["COL_1"],
                    tags: [{ tag: "keep-me", type: 0 }, { tag: "zotero-sync: revisar titulo", type: 0 }],
                });
                const attP1 = h1.makeItem({ id: 107, key: "ATT_P1", isAttachment: true, parentID: oldP1.id, title: "scan1.pdf" });
                h1.recognitionBehavior.set("ATT_P1", {
                    parentKey: "NEW_P1",
                    itemType: "journalArticle",
                    title: "Promoted Paper One",
                    fields: { DOI: "10.1000/one", libraryCatalog: "DOI.org (Crossref)" },
                    creators: [{ firstName: "Ada", lastName: "Lovelace" }],
                });

                const oldP2 = h1.makeItem({
                    id: 108,
                    key: "OLD_P2",
                    itemType: "document",
                    title: "scan2",
                    tags: [{ tag: "zotero-sync: revisar titulo", type: 0 }],
                });
                const attP2 = h1.makeItem({ id: 109, key: "ATT_P2", isAttachment: true, parentID: oldP2.id, title: "scan2.pdf" });
                h1.recognitionBehavior.set("ATT_P2", {
                    parentKey: "NEW_P2",
                    itemType: "journalArticle",
                    title: "Universidade de Sao Paulo",
                    creators: [{ firstName: "Maria", lastName: "Souza" }],
                });

                const oldSame = h1.makeItem({ id: 110, key: "OLD_SAME", itemType: "document", title: "same_parent" });
                const attSame = h1.makeItem({ id: 111, key: "ATT_SAME", isAttachment: true, parentID: oldSame.id, title: "same_parent.pdf" });
                h1.recognitionBehavior.set("ATT_SAME", { reuseParentID: oldSame.id });

                const mixedKeys = ["ATT_RB", "ATT_MISSING", "DOC_ONLY", "ATT_ORPHAN", "ATT_NONFB", "ATT_P1", "ATT_P2", "ATT_SAME"];
                const res1 = await h1.invoke("/zoteroSyncRecognize/recognize", { itemKeys: mixedKeys, reRecognize: true }, token);
                assert.strictEqual(res1.status, 200);
                assert.strictEqual(res1.json.requested, 8);
                assert.strictEqual(res1.json.processed, 4);
                assert.strictEqual(res1.json.fallbackParents, 0);
                assert.strictEqual(res1.json.skipped, 6);
                assert.deepStrictEqual(res1.json.details, [
                    { key: "ATT_RB", reason: "no_better_metadata" },
                    { key: "ATT_MISSING", reason: "not_found" },
                    { key: "DOC_ONLY", reason: "not_attachment" },
                    { key: "ATT_ORPHAN", reason: "no_parent" },
                    { key: "ATT_NONFB", reason: "parent_not_fallback" },
                    { key: "ATT_SAME", reason: "no_better_metadata" },
                ]);
                assert.deepStrictEqual(
                    res1.json.createdParents.map((p) => [p.attachmentKey, p.parentKey, p.replacedParentKey, p.source]),
                    [
                        ["ATT_P1", "NEW_P1", "OLD_P1", "rerecognized"],
                        ["ATT_P2", "NEW_P2", "OLD_P2", "rerecognized"],
                    ]
                );

                // Verify state transitions & tag/collection transfer
                assert.strictEqual(attRb.parentID, oldRb.id);
                assert.strictEqual(oldRb.deleted, false);
                assert.strictEqual(h1.itemsByKey.get("1:WEAK_NEW").deleted, true);

                assert.strictEqual(oldP1.deleted, true);
                assert.deepStrictEqual(h1.itemsByKey.get("1:NEW_P1").getCollections(), ["COL_1"]);
                assert.deepStrictEqual(h1.itemsByKey.get("1:NEW_P1").getTags().map((t) => t.tag), ["keep-me"]);
                assert.strictEqual(attP1.parentID, h1.itemsByKey.get("1:NEW_P1").id);

                assert.strictEqual(oldP2.deleted, true);
                assert.deepStrictEqual(
                    h1.itemsByKey.get("1:NEW_P2").getTags().map((t) => t.tag),
                    ["zotero-sync: revisar titulo"]
                );
                assert.strictEqual(attP2.parentID, h1.itemsByKey.get("1:NEW_P2").id);

                assert.strictEqual(oldSame.deleted, false);
                assert.strictEqual(attSame.parentID, oldSame.id);

                // Verify O(1) batching counts and exact write order inside finalize transaction
                assert.strictEqual(h1.stats.getAsyncCalls.length, 3);
                assert(h1.stats.getAsyncCalls.every((arg) => Array.isArray(arg)));
                assert.strictEqual(h1.stats.recognizeItemsCalls.length, 1);
                assert.deepStrictEqual(h1.stats.recognizeItemsCalls[0], ["ATT_RB", "ATT_P1", "ATT_P2", "ATT_SAME"]);
                assert.strictEqual(h1.stats.executeTransactionCalls, 2);
                assert.strictEqual(h1.stats.saveTxCalls.length, 0);
                assert.deepStrictEqual(h1.stats.txSaveBatches[0], ["ATT_RB", "ATT_P1", "ATT_P2", "ATT_SAME"]);
                assert.deepStrictEqual(
                    h1.stats.txSaveBatches[1],
                    ["ATT_RB", "WEAK_NEW", "NEW_P1", "OLD_P1", "NEW_P2", "OLD_P2", "ATT_SAME"]
                );

                // 2. Recognition error isolation: batch throw retries individually and restores only failed item
                const h2 = createHarness();
                const oldOk1 = h2.makeItem({ id: 200, key: "OLD_OK1", itemType: "document", title: "ok1" });
                const attOk1 = h2.makeItem({ id: 201, key: "ATT_OK1", isAttachment: true, parentID: oldOk1.id, title: "ok1.pdf" });
                h2.recognitionBehavior.set("ATT_OK1", {
                    parentKey: "NEW_OK1",
                    itemType: "journalArticle",
                    title: "Recovered Paper 1",
                    fields: { DOI: "10.1000/ok1" },
                });

                const oldBoom = h2.makeItem({ id: 202, key: "OLD_BOOM", itemType: "document", title: "boom" });
                const attBoom = h2.makeItem({ id: 203, key: "ATT_BOOM", isAttachment: true, parentID: oldBoom.id, title: "boom.pdf" });
                h2.recognitionBehavior.set("ATT_BOOM", { throwError: "pdf parse boom" });

                const oldOk2 = h2.makeItem({ id: 204, key: "OLD_OK2", itemType: "document", title: "ok2" });
                const attOk2 = h2.makeItem({ id: 205, key: "ATT_OK2", isAttachment: true, parentID: oldOk2.id, title: "ok2.pdf" });
                h2.recognitionBehavior.set("ATT_OK2", {
                    parentKey: "NEW_OK2",
                    itemType: "journalArticle",
                    title: "Recovered Paper 2",
                    fields: { DOI: "10.1000/ok2" },
                });

                const res2 = await h2.invoke(
                    "/zoteroSyncRecognize/recognize",
                    { itemKeys: ["ATT_OK1", "ATT_BOOM", "ATT_OK2"], reRecognize: true },
                    token
                );
                assert.strictEqual(res2.status, 200);
                assert.strictEqual(res2.json.requested, 3);
                assert.strictEqual(res2.json.processed, 3);
                assert.strictEqual(res2.json.skipped, 1);
                assert.deepStrictEqual(res2.json.details, [
                    { key: "ATT_BOOM", reason: "recognize_error", error: "pdf parse boom" },
                ]);
                assert.deepStrictEqual(
                    res2.json.createdParents.map((p) => p.parentKey),
                    ["NEW_OK1", "NEW_OK2"]
                );
                assert.strictEqual(attBoom.parentID, oldBoom.id);
                assert.strictEqual(oldBoom.deleted, false);
                assert.strictEqual(attOk1.parentID, h2.itemsByKey.get("1:NEW_OK1").id);
                assert.strictEqual(attOk2.parentID, h2.itemsByKey.get("1:NEW_OK2").id);
                assert.strictEqual(oldOk1.deleted, true);
                assert.strictEqual(oldOk2.deleted, true);
                assert.strictEqual(h2.stats.executeTransactionCalls, 2);
                assert.strictEqual(h2.stats.saveTxCalls.length, 0);
                // Batch call failed after ATT_OK1 succeeded, so retry only runs ATT_BOOM and ATT_OK2
                assert.deepStrictEqual(h2.stats.recognizeItemsCalls, [
                    ["ATT_OK1", "ATT_BOOM", "ATT_OK2"],
                    ["ATT_BOOM"],
                    ["ATT_OK2"],
                ]);

                // 3. O(1) call counts and latency comparison at N=50 (2ms DB latency, 5ms recognize latency)
                const N = 50;
                const h3 = createHarness({ dbDelayMs: 2, recognizeDelayMs: 5 });
                const keys50 = [];
                for (let i = 0; i < N; i++) {
                    const oldP = h3.makeItem({
                        id: 1000 + i * 2,
                        key: `OLDFB${i}`,
                        itemType: "document",
                        title: `scan_${i}`,
                    });
                    const att = h3.makeItem({
                        id: 1001 + i * 2,
                        key: `ATTFB${i}`,
                        isAttachment: true,
                        parentID: oldP.id,
                        title: `scan_${i}.pdf`,
                    });
                    h3.recognitionBehavior.set(att.key, {
                        parentKey: `NEWART${i}`,
                        itemType: "journalArticle",
                        title: `Article ${i}`,
                        fields: { DOI: `10.1000/art.${i}` },
                    });
                    keys50.push(att.key);
                }

                const t0 = performance.now();
                const res3 = await h3.invoke("/zoteroSyncRecognize/recognize", { itemKeys: keys50, reRecognize: true }, token);
                const elapsedMs = performance.now() - t0;

                assert.strictEqual(res3.status, 200);
                assert.strictEqual(res3.json.requested, N);
                assert.strictEqual(res3.json.processed, N);
                assert.strictEqual(res3.json.createdParents.length, N);
                assert.strictEqual(res3.json.skipped, 0);
                assert.strictEqual(h3.stats.getAsyncCalls.length, 3);
                assert.strictEqual(h3.stats.recognizeItemsCalls.length, 1);
                assert.strictEqual(h3.stats.executeTransactionCalls, 2);
                assert.strictEqual(h3.stats.saveTxCalls.length, 0);
                // Serial baseline at N=50: 150*2ms getAsync + 150*2ms saveTx + 50*5ms recognize >= 850ms (~938ms observed)
                const serialLowerBoundMs = N * 3 * 2 + N * 3 * 2 + N * 5;
                assert(
                    elapsedMs < serialLowerBoundMs / 3,
                    `Expected batched N=${N} latency (${elapsedMs.toFixed(1)}ms) to be well below serial baseline (${serialLowerBoundMs}ms)`
                );

                console.log(
                    `ALL_RERECOGNIZE_BATCHING_TESTS_OK elapsed_ms=${elapsedMs.toFixed(1)} serial_floor_ms=${serialLowerBoundMs}`
                );
            })().catch((err) => {
                console.error(err && err.stack ? err.stack : err);
                process.exit(1);
            });
            """
        )

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                ["node", "-e", harness_script, str(bootstrap_path), tmp],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Node harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertIn("ALL_RERECOGNIZE_BATCHING_TESTS_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
