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


if __name__ == "__main__":
    unittest.main()
