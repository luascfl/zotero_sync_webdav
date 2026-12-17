import html
import json
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import zotero_sync_webdav as zsync


PLUGIN_BOOTSTRAP_PATH = Path(__file__).resolve().parents[1] / "zotero_sync_recognizer" / "bootstrap.js"

NODE_STATUS_HARNESS = r"""
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const bootstrapPath = process.argv[1];
const homeDir = process.argv[2];
const scenarioJson = process.argv[3];
const scenario = JSON.parse(scenarioJson);

function makeElement(tagName) {
	const attrs = new Map();
	const listeners = new Map();
	const el = {
		tagName: String(tagName || "").toUpperCase(),
		id: "",
		className: "",
		textContent: "",
		hidden: false,
		disabled: false,
		type: "",
		max: 0,
		value: 0,
		children: [],
		parentNode: null,
		style: {},
		get firstChild() {
			return this.children.length ? this.children[0] : null;
		},
		appendChild(child) {
			child.parentNode = this;
			this.children.push(child);
			return child;
		},
		remove() {
			if (this.parentNode) {
				this.parentNode.children = this.parentNode.children.filter(c => c !== this);
				this.parentNode = null;
			}
		},
		setAttribute(name, value) {
			attrs.set(name, String(value));
		},
		getAttribute(name) {
			return attrs.has(name) ? attrs.get(name) : null;
		},
		hasAttribute(name) {
			return attrs.has(name);
		},
		removeAttribute(name) {
			attrs.delete(name);
			if (name === "value") {
				this.value = undefined;
			}
		},
		classList: {
			toggle(cls, force) {
				const parts = new Set(String(el.className || "").split(/\s+/).filter(Boolean));
				const shouldAdd = force === undefined ? !parts.has(cls) : Boolean(force);
				if (shouldAdd) {
					parts.add(cls);
				} else {
					parts.delete(cls);
				}
				el.className = Array.from(parts).join(" ");
				return shouldAdd;
			},
			contains(cls) {
				return String(el.className || "").split(/\s+/).includes(cls);
			},
		},
		addEventListener(type, fn) {
			if (!listeners.has(type)) {
				listeners.set(type, []);
			}
			listeners.get(type).push(fn);
		},
		click() {
			for (const fn of listeners.get("click") || []) {
				fn();
			}
		},
	};
	return el;
}

function collectText(node) {
	if (!node) return "";
	if (node.hidden) return "";
	if (!node.children || !node.children.length) {
		return node.textContent || "";
	}
	return (node.textContent || "") + node.children.map(collectText).join(" ");
}

const fileActions = [];
function makeNsIFile(initialPath) {
	let currentPath = initialPath;
	return {
		get path() { return currentPath; },
		initWithPath(p) { currentPath = p; },
		exists() {
			try {
				fs.statSync(currentPath);
				return true;
			} catch (_e) {
				return false;
			}
		},
		launch() {
			fileActions.push({ action: "launch", path: currentPath });
		},
		reveal() {
			fileActions.push({ action: "reveal", path: currentPath });
		},
	};
}

const head = makeElement("head");
const body = makeElement("body");
const doc = {
	title: "",
	head,
	body,
	createElement: makeElement,
	getElementById(id) {
		const queue = [...head.children, ...body.children];
		while (queue.length) {
			const node = queue.shift();
			if (node.id === id) return node;
			if (node.children) queue.push(...node.children);
		}
		return null;
	},
};

let closedCount = 0;
const win = {
	document: doc,
	setInterval() { return 1; },
	clearInterval() {},
	close() { closedCount += 1; },
};

const readOverride = scenario.readOverride || null;
const sandbox = {
	console,
	Map,
	Set,
	Date,
	Number,
	Error,
	JSON,
	String,
	Array,
	Boolean,
	Math,
	Ci: { nsIFile: "nsIFile" },
	Cc: {
		"@mozilla.org/file/local;1": {
			createInstance() {
				return makeNsIFile("");
			},
		},
	},
	Services: {
		dirsvc: {
			get(key) {
				if (key === "Home") return makeNsIFile(homeDir);
				throw new Error("Unsupported dirsvc key: " + key);
			},
		},
	},
	Zotero: {
		debug() {},
		logError() {},
		File: {
			pathToFile(filePath) {
				return makeNsIFile(filePath);
			},
			async getContentsAsync(filePath) {
				if (readOverride === "unreadable") {
					const err = new Error("EACCES: permission denied, open " + filePath);
					err.code = "EACCES";
					throw err;
				}
				if (readOverride === "notfound") {
					const err = new Error("NS_ERROR_FILE_NOT_FOUND: " + filePath);
					err.name = "NotFoundError";
					throw err;
				}
				return fs.readFileSync(filePath, "utf8");
			},
		},
	},
};

vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });

(async () => {
	const mode = scenario.mode;
	if (mode === "readSnapshot") {
		const snap = await sandbox.readSyncStatusSnapshot();
		process.stdout.write(JSON.stringify({ snapshot: snap }));
		return;
	}
	if (mode === "openLog") {
		const outcome = sandbox.openSyncLog();
		process.stdout.write(JSON.stringify({ outcome, fileActions }));
		return;
	}
	if (mode === "render") {
		const statusState = { window: win, timer: null, refreshing: false };
		sandbox.buildStatusWindow(statusState);
		sandbox.renderStatusWindow(
			statusState,
			scenario.snapshot,
			scenario.nowMs !== undefined ? scenario.nowMs : Date.now()
		);
		if (scenario.clickOpenLog) {
			statusState.openLogButton.click();
		}
		if (scenario.clickClose) {
			statusState.closeButton.click();
		}
		const styleEl = doc.getElementById("zotero-sync-status-style");
		process.stdout.write(JSON.stringify({
			title: statusState.title.textContent,
			stage: statusState.stage.textContent,
			progressHidden: statusState.progressSection.hidden,
			progressHasValueAttr: statusState.progress.hasAttribute("value"),
			progressValue: statusState.progress.value,
			progressLabel: statusState.progressLabel.textContent,
			summaryHidden: statusState.summarySection.hidden,
			metrics: Object.fromEntries(
				Object.entries(statusState.metrics).map(([k, el]) => [k, el.textContent])
			),
			summaryText: collectText(statusState.summarySection),
			alertHidden: statusState.alertBox.hidden,
			alertClass: statusState.alertBox.className,
			alertTitle: statusState.alertTitle.textContent,
			alertHelper: statusState.alertHelper.textContent,
			readonlyHidden: statusState.readonlyNote.hidden,
			updated: statusState.updated.textContent,
			openLogDisabled: statusState.openLogButton.disabled,
			openLogHighlighted: statusState.openLogButton.classList.contains("is-highlighted"),
			openLogDataHighlighted: statusState.openLogButton.getAttribute("data-highlighted"),
			hasRefreshButton: Boolean(statusState.refreshButton && statusState.refreshButton.textContent === "Atualizar"),
			hasCloseButton: Boolean(statusState.closeButton && statusState.closeButton.textContent === "Fechar"),
			styleText: styleEl ? styleEl.textContent : "",
			fileActions,
			closedCount,
		}));
	}
})().catch(err => {
	console.error(err);
	process.exit(1);
});
"""


def _find_chromium_binary():
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        binary = shutil.which(candidate)
        if binary:
            return binary
    return None


class SyncStatusTests(unittest.TestCase):
    """Verify the local status snapshot consumed by the Zotero extension."""

    def _run_status_harness(self, home_dir: Path, scenario: dict) -> dict:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to test bootstrap.js status window")
        proc = subprocess.run(
            [
                node,
                "-e",
                NODE_STATUS_HARNESS,
                str(PLUGIN_BOOTSTRAP_PATH),
                str(home_dir),
                json.dumps(scenario),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(proc.stdout)

    def test_publish_running_status_exposes_progress_and_duplicate_counts(self):
        stats = {
            "sync_started_at": "2026-09-13T15:00:00+00:00",
            "processed": 18,
            "folder_total_pdfs": 40,
            "added": 2,
            "skipped": 16,
            "errors": 1,
            "blocked_duplicate_risk": 3,
            "bibliographic_duplicate_groups": 4,
            "review_tags_applied": 2,
            "auto_duplicate_cleanup_skipped": 1,
            "pending_desktop_imports": ["pending.pdf"],
            "last_error": "Falha ao importar pending.pdf",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            status_file = Path(temp_dir) / "sync_status.json"
            with patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)):
                zsync.publish_sync_status(stats, "running", "Processando PDFs")

            snapshot = json.loads(status_file.read_text(encoding="utf-8"))

        self.assertEqual(snapshot["schemaVersion"], 1)
        self.assertEqual(snapshot["state"], "running")
        self.assertEqual(snapshot["stage"], "Processando PDFs")
        self.assertEqual(snapshot["progress"], {"processed": 18, "total": 40})
        self.assertEqual(
            snapshot["counts"],
            {
                "added": 2,
                "existing": 16,
                "errors": 1,
                "duplicateBlocks": 3,
                "duplicateGroups": 4,
                "duplicateReview": 3,
                "pendingImports": 1,
                "pending": 0,
            },
        )
        self.assertEqual(snapshot["lastError"], "Falha ao importar pending.pdf")

    def test_publish_completed_status_records_completion_time(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            status_file = Path(temp_dir) / "sync_status.json"
            with patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)):
                zsync.publish_sync_status(
                    {},
                    "completed",
                    "Sincronização finalizada",
                    "2026-09-13T15:10:00+00:00",
                )

            snapshot = json.loads(status_file.read_text(encoding="utf-8"))

        self.assertEqual(snapshot["state"], "completed")
        self.assertEqual(snapshot["completedAt"], "2026-09-13T15:10:00+00:00")
        self.assertNotIn("lastError", snapshot)

    def test_record_sync_error_preserves_latest_actionable_error(self):
        stats = {"errors": 2}

        zsync.record_sync_error(stats, "Falha ao importar exemplo.pdf")

        self.assertEqual(stats["errors"], 3)
        self.assertEqual(stats["last_error"], "Falha ao importar exemplo.pdf")

    def test_status_window_uses_theme_aware_system_colors(self):
        source = PLUGIN_BOOTSTRAP_PATH.read_text(encoding="utf-8")
        start = source.index("function getStatusWindowStyles(")
        end = source.index("function openStatusWindow(", start)
        status_ui_source = source[start:end]

        self.assertIn("color-scheme: light dark;", status_ui_source)
        self.assertIn("background-color: Canvas;", status_ui_source)
        self.assertIn("color: CanvasText;", status_ui_source)
        self.assertIn("color: GrayText;", status_ui_source)
        self.assertIn("h1, p {", status_ui_source)
        self.assertIn("margin: 0;", status_ui_source)
        self.assertNotIn("#6a6a6a", status_ui_source)

    def test_read_snapshot_classifies_missing_unreadable_and_invalid_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)

            missing = self._run_status_harness(home, {"mode": "readSnapshot"})["snapshot"]
            self.assertEqual(missing["state"], "unavailable")
            self.assertEqual(missing["reason"], "missing")
            self.assertIn("ainda não foi criado", missing["message"])
            self.assertNotIn("ENOENT", missing["message"])

            status_file = home / ".cache" / "zotero_sync_webdav" / "sync_status.json"
            status_file.parent.mkdir(parents=True)
            status_file.write_text("{invalid json", encoding="utf-8")

            invalid = self._run_status_harness(home, {"mode": "readSnapshot"})["snapshot"]
            self.assertEqual(invalid["state"], "unavailable")
            self.assertEqual(invalid["reason"], "invalid")
            self.assertIn("dados inválidos", invalid["message"])
            self.assertNotIn("SyntaxError", invalid["message"])

            status_file.write_text("[]", encoding="utf-8")
            non_object = self._run_status_harness(home, {"mode": "readSnapshot"})["snapshot"]
            self.assertEqual(non_object["state"], "unavailable")
            self.assertEqual(non_object["reason"], "invalid")

            status_file.write_text('{"state": "completed"}', encoding="utf-8")
            unreadable = self._run_status_harness(
                home, {"mode": "readSnapshot", "readOverride": "unreadable"}
            )["snapshot"]
            self.assertEqual(unreadable["state"], "unavailable")
            self.assertEqual(unreadable["reason"], "unreadable")
            self.assertIn("Não foi possível ler", unreadable["message"])
            self.assertNotIn("EACCES", unreadable["message"])

    def test_open_sync_log_launches_today_log_or_reveals_logs_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            logs_dir = home / ".cache" / "zotero_sync_webdav" / "logs"
            today_log = logs_dir / "zotero_sync_today.log"

            # Neither exists yet
            none_result = self._run_status_harness(home, {"mode": "openLog"})
            self.assertFalse(none_result["outcome"]["ok"])
            self.assertEqual(none_result["fileActions"], [])

            # Directory exists, today's log does not -> reveals logs directory
            logs_dir.mkdir(parents=True)
            dir_result = self._run_status_harness(home, {"mode": "openLog"})
            self.assertTrue(dir_result["outcome"]["ok"])
            self.assertEqual(dir_result["outcome"]["opened"], "directory")
            self.assertEqual(
                dir_result["fileActions"],
                [{"action": "reveal", "path": str(logs_dir)}],
            )

            # Today's log exists -> launches today's log file
            today_log.write_text("log line\n", encoding="utf-8")
            file_result = self._run_status_harness(home, {"mode": "openLog"})
            self.assertTrue(file_result["outcome"]["ok"])
            self.assertEqual(file_result["outcome"]["opened"], "file")
            self.assertEqual(
                file_result["fileActions"],
                [{"action": "launch", "path": str(today_log)}],
            )

    def test_render_status_window_preserves_all_metrics_alongside_last_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "failed",
                "stage": "Processando PDFs",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 18, "total": 40},
                "counts": {
                    "added": 2,
                    "existing": 16,
                    "pending": 3,
                    "pendingImports": 1,
                    "errors": 1,
                    "duplicateBlocks": 3,
                    "duplicateReview": 3,
                    "duplicateGroups": 4,
                },
                "lastError": "Falha ao importar pending.pdf",
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": snapshot, "clickClose": True},
            )

        self.assertEqual(rendered["title"], "Sincronização interrompida")
        self.assertFalse(rendered["summaryHidden"])
        self.assertEqual(
            rendered["metrics"],
            {
                "added": "2",
                "existing": "16",
                "pending": "3",
                "pendingImports": "1",
                "errors": "1",
                "duplicateBlocks": "3",
                "duplicateReview": "3",
                "duplicateGroups": "4",
            },
        )
        for label in (
            "Adicionados",
            "Existentes",
            "Pendências",
            "Fila",
            "Erros",
            "Bloqueios de duplicata",
            "Revisões",
            "Grupos duplicados",
        ):
            self.assertIn(label, rendered["summaryText"])
        self.assertFalse(rendered["alertHidden"])
        self.assertIn("Último erro: Falha ao importar pending.pdf", rendered["alertTitle"])
        self.assertTrue(rendered["hasRefreshButton"])
        self.assertTrue(rendered["hasCloseButton"])
        self.assertFalse(rendered["openLogDisabled"])
        self.assertEqual(rendered["closedCount"], 1)

    def test_render_status_window_uses_indeterminate_progress_during_setup(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "running",
                "stage": "Preparando sincronização",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 0, "total": 0},
                "counts": {},
            }
            now_ms = 1797420660000  # 2026-12-16T11:31:00Z (1 min after updatedAt)
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": snapshot, "nowMs": now_ms},
            )

        self.assertEqual(rendered["title"], "Sincronização em andamento")
        self.assertFalse(rendered["progressHidden"])
        self.assertFalse(rendered["progressHasValueAttr"])
        self.assertEqual(
            rendered["progressLabel"],
            "Preparando arquivos para sincronização...",
        )
        self.assertNotIn("0%", rendered["progressLabel"])
        self.assertNotIn("Nenhum PDF em processamento.", rendered["progressLabel"])
        self.assertFalse(rendered["openLogHighlighted"])

    def test_render_status_window_flags_stale_running_snapshot_and_highlights_log(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "running",
                "stage": "Processando PDFs",
                "updatedAt": "2026-12-16T11:00:00Z",
                "progress": {"processed": 5, "total": 20},
                "counts": {"added": 1, "existing": 4},
            }
            # 20 minutes after updatedAt (> 15 minute stale threshold)
            now_ms = 1797420000000
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": snapshot, "nowMs": now_ms},
            )

        self.assertEqual(rendered["title"], "Sincronização possivelmente interrompida")
        self.assertFalse(rendered["alertHidden"])
        self.assertIn("15 minutos", rendered["alertTitle"])
        self.assertIn("log", rendered["alertHelper"].lower())
        self.assertTrue(rendered["openLogHighlighted"])
        self.assertEqual(rendered["openLogDataHighlighted"], "true")

    def test_render_status_window_unavailable_enables_open_log_button(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            logs_dir = home / ".cache" / "zotero_sync_webdav" / "logs"
            logs_dir.mkdir(parents=True)
            snapshot = {
                "state": "unavailable",
                "reason": "missing",
                "message": "O arquivo de status local ainda não foi criado pelo sincronizador.",
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": snapshot, "clickOpenLog": True},
            )

        self.assertEqual(rendered["title"], "Status indisponível")
        self.assertTrue(rendered["progressHidden"])
        self.assertTrue(rendered["summaryHidden"])
        self.assertFalse(rendered["alertHidden"])
        self.assertFalse(rendered["readonlyHidden"])
        self.assertFalse(rendered["openLogDisabled"])
        self.assertEqual(
            rendered["fileActions"],
            [{"action": "reveal", "path": str(logs_dir)}],
        )

    def test_finalize_execution_publishes_failed_sync_outcome_to_status_file(self):
        stats = {"added": 0, "skipped": 0, "errors": 0}
        zsync.record_sync_error(stats, "Mount rclone sem leitura")
        outcome = zsync.SyncOutcome(
            terminal_state="failed",
            exit_code=1,
            stage="Falha ao ler conteúdo do mount",
            error_message="Mount rclone sem leitura",
            notification_urgency="critical",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            status_file = Path(temp_dir) / "sync_status.json"
            with (
                patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)),
                patch.object(zsync, "LOG_FILE_PATH", None),
                patch.object(zsync, "update_pending_import_queue_files"),
                patch.object(zsync, "send_completion_notification") as mock_notify,
            ):
                returned = zsync.finalize_execution(stats, outcome=outcome)

            snapshot = json.loads(status_file.read_text(encoding="utf-8"))

        self.assertEqual(returned, outcome)
        self.assertEqual(snapshot["schemaVersion"], 1)
        self.assertEqual(snapshot["state"], "failed")
        self.assertEqual(snapshot["stage"], "Falha ao ler conteúdo do mount")
        self.assertGreaterEqual(snapshot["counts"]["errors"], 1)
        self.assertEqual(snapshot["lastError"], "Mount rclone sem leitura")
        self.assertIn("completedAt", snapshot)
        mock_notify.assert_called_once_with(stats, None, outcome=outcome)


class StatusWindowAccessibilityTests(unittest.TestCase):
    """Verify WCAG 2.2 language, progress labeling, and ARIA live regions in bootstrap.js."""

    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js harness")
    def test_status_window_sets_lang_progress_label_and_deduplicated_live_regions(self):
        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_path = repo_root / "zotero_sync_recognizer" / "bootstrap.js"

        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const fs = require("fs");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];

            class FakeElement {
                constructor(tagName) {
                    this.tagName = tagName.toLowerCase();
                    this.children = [];
                    this.parentNode = null;
                    this.attributes = {};
                    this.style = { cssText: "" };
                    this.listeners = {};
                    this.hidden = false;
                    this.id = "";
                    this._textContent = "";
                    this.textWrites = [];
                }
                get textContent() {
                    return this._textContent;
                }
                set textContent(value) {
                    this._textContent = String(value);
                    this.textWrites.push(this._textContent);
                }
                get firstChild() {
                    return this.children[0] || null;
                }
                appendChild(child) {
                    child.parentNode = this;
                    this.children.push(child);
                    return child;
                }
                remove() {
                    if (!this.parentNode) return;
                    const idx = this.parentNode.children.indexOf(this);
                    if (idx >= 0) this.parentNode.children.splice(idx, 1);
                    this.parentNode = null;
                }
                setAttribute(name, value) {
                    this.attributes[name] = String(value);
                }
                getAttribute(name) {
                    return Object.prototype.hasOwnProperty.call(this.attributes, name)
                        ? this.attributes[name]
                        : null;
                }
                addEventListener(event, fn) {
                    this.listeners[event] = fn;
                }
                contains(node) {
                    let cur = node;
                    while (cur) {
                        if (cur === this) return true;
                        cur = cur.parentNode;
                    }
                    return false;
                }
            }

            let snapshots = [
                {
                    state: "unavailable",
                    message: "snapshot ausente",
                },
            ];
            let snapshotIndex = 0;
            let liveRegionsMountedBeforeFirstRead = false;

            const htmlEl = new FakeElement("html");
            const bodyEl = new FakeElement("body");
            htmlEl.appendChild(bodyEl);

            const doc = {
                documentElement: htmlEl,
                body: bodyEl,
                title: "",
                readyState: "complete",
                createElement: (tag) => new FakeElement(tag),
            };

            let pollCallback = null;
            let pollInterval = null;
            const fakeWindow = {
                document: doc,
                closed: false,
                setInterval: (fn, ms) => {
                    pollCallback = fn;
                    pollInterval = ms;
                    return 42;
                },
                clearInterval: () => {},
                addEventListener: () => {},
                close: () => { fakeWindow.closed = true; },
            };

            const Zotero = {
                debug: () => {},
                logError: (err) => { throw err; },
                File: {
                    getContentsAsync: async () => {
                        const mainEl = bodyEl.children.find((c) => c.tagName === "main");
                        const hasStatus = Boolean(
                            mainEl && mainEl.children.some((c) => c.getAttribute("role") === "status")
                        );
                        const hasAlert = Boolean(
                            mainEl && mainEl.children.some((c) => c.getAttribute("role") === "alert")
                        );
                        if (snapshotIndex === 0) {
                            liveRegionsMountedBeforeFirstRead = hasStatus && hasAlert;
                        }
                        const current = snapshots[Math.min(snapshotIndex, snapshots.length - 1)];
                        if (current.state === "unavailable") {
                            throw new Error(current.message);
                        }
                        return JSON.stringify(current);
                    },
                },
            };

            const sandbox = {
                Zotero,
                Services: { dirsvc: { get: () => ({ path: "/tmp/fake-home" }) } },
                Ci: { nsIFile: {} },
                Map,
                Date,
                Number,
                Math,
            };

            const code = fs.readFileSync(bootstrapPath, "utf8");
            vm.runInNewContext(code, sandbox, { filename: bootstrapPath });

            (async () => {
                const statusState = {
                    window: fakeWindow,
                    timer: null,
                    refreshing: false,
                };
                sandbox.buildStatusWindow(statusState);

                // Allow the initial async refreshStatusWindow() to settle.
                await new Promise((r) => setImmediate(r));

                // 1. Document language (WCAG 3.1.1 / H57).
                assert.strictEqual(doc.documentElement.lang, "pt-BR");

                // 2. Progress bar accessible name (WCAG 4.1.2 / ARIA16).
                assert.strictEqual(statusState.progressLabel.id, "zotero-sync-progress-label");
                assert.strictEqual(
                    statusState.progress.getAttribute("aria-labelledby"),
                    statusState.progressLabel.id
                );

                // 3. Live regions mounted before initial refresh with proper ARIA attributes (WCAG 4.1.3).
                assert.strictEqual(liveRegionsMountedBeforeFirstRead, true);
                assert.strictEqual(pollInterval, 2000);
                assert.strictEqual(statusState.statusLiveRegion.getAttribute("role"), "status");
                assert.strictEqual(statusState.statusLiveRegion.getAttribute("aria-live"), "polite");
                assert.strictEqual(statusState.statusLiveRegion.getAttribute("aria-atomic"), "true");
                assert.strictEqual(statusState.alertLiveRegion.getAttribute("role"), "alert");
                assert.strictEqual(statusState.alertLiveRegion.getAttribute("aria-live"), "assertive");
                assert.strictEqual(statusState.alertLiveRegion.getAttribute("aria-atomic"), "true");

                // 4. Timestamp element must stay outside both live regions.
                assert.strictEqual(statusState.statusLiveRegion.contains(statusState.updated), false);
                assert.strictEqual(statusState.alertLiveRegion.contains(statusState.updated), false);

                // 5. Initial unavailable state hides progress and announces once in polite region.
                assert.strictEqual(statusState.progress.hidden, true);
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 1);
                assert(statusState.statusLiveRegion.textContent.includes("Status indisponível"));
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 0);

                // Unchanged poll for unavailable must not rewrite live regions.
                await pollCallback();
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 1);
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 0);

                // 6. Running state with progress and lastError routes to polite + alert regions.
                snapshots = [
                    {
                        state: "running",
                        stage: "Processando PDFs",
                        progress: { processed: 18, total: 40 },
                        counts: { added: 2, existing: 16, errors: 1, duplicateBlocks: 0, duplicateGroups: 0, duplicateReview: 0 },
                        lastError: "Falha ao importar pending.pdf",
                        updatedAt: "2026-09-13T15:00:00+00:00",
                    },
                ];
                snapshotIndex = 0;
                await pollCallback();
                assert.strictEqual(statusState.progress.hidden, false);
                assert.strictEqual(statusState.progress.value, 45);
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 2);
                assert(statusState.statusLiveRegion.textContent.includes("45%"));
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 1);
                assert(statusState.alertLiveRegion.textContent.includes("Falha ao importar pending.pdf"));

                // Repeat 2000ms poll with only updatedAt changed must NOT rewrite live regions.
                snapshots = [
                    {
                        ...snapshots[0],
                        updatedAt: "2026-09-13T15:00:02+00:00",
                    },
                ];
                await pollCallback();
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 2);
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 1);

                // Progress update with same lastError updates polite region only.
                snapshots = [
                    {
                        ...snapshots[0],
                        progress: { processed: 20, total: 40 },
                        updatedAt: "2026-09-13T15:00:04+00:00",
                    },
                ];
                await pollCallback();
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 3);
                assert(statusState.statusLiveRegion.textContent.includes("50%"));
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 1);

                // 7. Clearing lastError clears alert region and resets tracking so repeat error re-announces.
                snapshots = [
                    {
                        state: "completed",
                        stage: "Sincronização finalizada",
                        progress: { processed: 40, total: 40 },
                        counts: { added: 4, existing: 36, errors: 0, duplicateBlocks: 0, duplicateGroups: 0, duplicateReview: 0 },
                        completedAt: "2026-09-13T15:05:00+00:00",
                    },
                ];
                await pollCallback();
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 4);
                assert(statusState.statusLiveRegion.textContent.includes("Última sincronização concluída"));
                assert.strictEqual(statusState.alertLiveRegion.textContent, "");
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 2);

                // Polling again in completed state does not write to either live region.
                await pollCallback();
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 4);
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 2);

                // Repeat occurrence of the same error must announce again.
                snapshots = [
                    {
                        state: "failed",
                        stage: "Erro fatal",
                        progress: { processed: 1, total: 10 },
                        counts: { added: 0, existing: 0, errors: 1, duplicateBlocks: 0, duplicateGroups: 0, duplicateReview: 0 },
                        lastError: "Falha ao importar pending.pdf",
                        updatedAt: "2026-09-13T15:10:00+00:00",
                    },
                ];
                await pollCallback();
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 3);
                assert(statusState.alertLiveRegion.textContent.includes("Sincronização interrompida"));
                assert(statusState.alertLiveRegion.textContent.includes("Falha ao importar pending.pdf"));

                // Repeat poll in failed state does not re-announce.
                await pollCallback();
                assert.strictEqual(statusState.alertLiveRegion.textWrites.length, 3);
            })().catch((err) => {
                console.error(err);
                process.exit(1);
            });
            """
        )

        proc = subprocess.run(
            ["node", "-e", harness_script, str(bootstrap_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node status window accessibility harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )


class StatusWindowReflowTests(unittest.TestCase):
    """Verify WCAG 2.2 SC 1.4.10 reflow layout in the Zotero status window."""

    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js harness")
    def test_build_status_window_sets_reflow_styles(self):
        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_path = repo_root / "zotero_sync_recognizer" / "bootstrap.js"

        harness_script = textwrap.dedent(
            """
            const assert = require("assert");
            const fs = require("fs");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];

            function makeElement(tag) {
                const el = {
                    tagName: tag.toLowerCase(),
                    textContent: "",
                    children: [],
                    attributes: {},
                    style: { cssText: "" },
                    listeners: {},
                    get firstChild() {
                        return this.children[0] || null;
                    },
                    appendChild(child) {
                        child.parentNode = this;
                        this.children.push(child);
                        return child;
                    },
                    remove() {
                        if (!this.parentNode) return;
                        const idx = this.parentNode.children.indexOf(this);
                        if (idx >= 0) this.parentNode.children.splice(idx, 1);
                        this.parentNode = null;
                    },
                    setAttribute(name, value) {
                        this.attributes[name] = String(value);
                    },
                    getAttribute(name) {
                        return Object.prototype.hasOwnProperty.call(this.attributes, name)
                            ? this.attributes[name]
                            : null;
                    },
                    addEventListener(event, fn) {
                        this.listeners[event] = fn;
                    },
                };
                return el;
            }

            const body = makeElement("body");
            body.appendChild(makeElement("div"));
            const doc = {
                documentElement: makeElement("html"),
                title: "",
                body,
                createElement: (tag) => makeElement(tag),
            };

            let closed = false;
            const statusState = {
                window: {
                    document: doc,
                    setInterval: () => 42,
                    clearInterval: () => {},
                    close: () => { closed = true; },
                },
                timer: null,
                refreshing: false,
            };

            const sandbox = {
                Zotero: {
                    debug: () => {},
                    logError: () => {},
                    getMainWindows: () => [],
                    Server: { Endpoints: {} },
                    File: {
                        getContentsAsync: async () => JSON.stringify({ state: "running", stage: "ok" }),
                    },
                },
                IOUtils: {
                    readUTF8: async () => JSON.stringify({ state: "running", stage: "ok" }),
                },
                Services: { dirsvc: { get: () => ({ path: "/tmp" }) } },
                Ci: { nsIFile: {} },
                Map,
                Date,
                setTimeout,
                clearTimeout,
            };

            const code = fs.readFileSync(bootstrapPath, "utf8");
            vm.runInNewContext(code, sandbox, { filename: bootstrapPath });
            sandbox.buildStatusWindow(statusState);

            function parseCssBlocks(cssText) {
                const blocks = {};
                const blockRe = /([^{}]+)\{([^{}]+)\}/g;
                let match;
                while ((match = blockRe.exec(String(cssText || ""))) !== null) {
                    const selector = match[1].trim();
                    const decls = {};
                    for (const decl of match[2].split(";")) {
                        const colon = decl.indexOf(":");
                        if (colon < 0) continue;
                        const prop = decl.slice(0, colon).trim().toLowerCase();
                        const val = decl.slice(colon + 1).trim().toLowerCase().replace(/\\s+/g, " ");
                        if (prop) decls[prop] = val;
                    }
                    blocks[selector] = Object.assign(blocks[selector] || {}, decls);
                }
                return blocks;
            }

            const styleEl = body.children.find((c) => c.tagName === "style");
            assert(styleEl, "embedded style element must exist");
            const cssBlocks = parseCssBlocks(styleEl.textContent);

            // Body must not hardcode min-width: 430px or 480px and must allow shrinking to 0.
            assert(!styleEl.textContent.includes("430px"), "stylesheet still has 430px");
            assert(!styleEl.textContent.includes("480px"), "stylesheet still has 480px");
            assert.strictEqual(cssBlocks["body"]["min-width"], "0", "body missing min-width: 0");

            // Main container must allow shrinking and stay within 100% width.
            const main = body.children.find((c) => c.tagName === "main");
            assert(main, "main element must exist");
            assert.strictEqual(cssBlocks["*, *::before, *::after"]["box-sizing"], "border-box");
            assert.strictEqual(cssBlocks[".status-main"]["width"], "100%");
            assert.strictEqual(cssBlocks[".status-main"]["min-width"], "0");

            // Text classes must shrink and wrap long unbroken paths/errors.
            for (const selector of [
                ".status-title",
                ".status-stage",
                ".status-progress-label",
                ".status-alert",
                ".status-alert-title",
                ".status-alert-helper",
                ".status-readonly-note",
                ".status-updated",
            ]) {
                assert(cssBlocks[selector], `${selector} rule must exist`);
                assert.strictEqual(cssBlocks[selector]["min-width"], "0", `${selector} missing min-width: 0`);
                assert.strictEqual(
                    cssBlocks[selector]["overflow-wrap"],
                    "anywhere",
                    `${selector} missing overflow-wrap: anywhere`
                );
            }

            // Footer must wrap controls cleanly within narrow viewports.
            const footer = body.children.find((c) => c.tagName === "footer");
            assert(footer, "footer element must exist");
            assert.strictEqual(cssBlocks[".status-footer"]["display"], "flex");
            assert.strictEqual(cssBlocks[".status-footer"]["flex-wrap"], "wrap");
            assert.strictEqual(cssBlocks[".status-footer"]["min-width"], "0");

            const closeButton = statusState.closeButton;
            assert(closeButton, "Fechar button must exist");
            assert.strictEqual(closeButton.textContent, "Fechar");
            closeButton.listeners.click();
            assert.strictEqual(closed, true, "clicking Fechar must close the status window");
            """
        )

        proc = subprocess.run(
            ["node", "-e", harness_script, str(bootstrap_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node reflow harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

    def test_packaged_xpi_matches_extension_sources(self):
        repo_root = Path(__file__).resolve().parent.parent
        xpi_path = repo_root / "zotero-sync-recognizer.xpi"
        ext_dir = repo_root / "zotero_sync_recognizer"

        with zipfile.ZipFile(xpi_path, "r") as archive:
            self.assertEqual(sorted(archive.namelist()), ["bootstrap.js", "manifest.json"])
            self.assertEqual(archive.read("bootstrap.js"), (ext_dir / "bootstrap.js").read_bytes())
            self.assertEqual(archive.read("manifest.json"), (ext_dir / "manifest.json").read_bytes())

    def test_rendered_status_window_reflows_at_320x380(self):
        browser = _find_chromium_binary()
        if not browser:
            self.skipTest("Chrome/Chromium is required to verify rendered 320x380 reflow")

        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_src = (repo_root / "zotero_sync_recognizer" / "bootstrap.js").read_text(encoding="utf-8")

        snapshots = {
            "running": {
                "state": "running",
                "stage": "Processando /home/usuario/Documentos/Biblioteca_Academica/Revisao_Sistematica_2026_LongPathSegment",
                "progress": {"processed": 18, "total": 40},
                "counts": {
                    "added": 2,
                    "existing": 16,
                    "errors": 1,
                    "duplicateBlocks": 3,
                    "duplicateGroups": 4,
                    "duplicateReview": 3,
                },
                "lastError": "Falha ao importar /mnt/webdav/Zotero/Psicologia_Clinica/Avaliacao_Neuropsicologica_2026_Revisao_Completa_Final_v2.pdf",
                "updatedAt": "2026-09-13T15:00:00+00:00",
            },
            "unavailable": {
                "state": "unavailable",
                "message": "Arquivo ausente em /home/usuario/.cache/zotero_sync_webdav/sync_status_snapshot_sem_espacos.json",
            },
        }

        def build_inner_doc(snapshot):
            return f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>Status</title></head>
<body>
<script>
window.Zotero = {{
  debug() {{}},
  logError() {{}},
  getMainWindows() {{ return []; }},
  Server: {{ Endpoints: {{}} }},
  File: {{ getContentsAsync: async () => {json.dumps(json.dumps(snapshot))} }},
}};
window.IOUtils = {{ readUTF8: async () => {json.dumps(json.dumps(snapshot))} }};
window.Services = {{ dirsvc: {{ get: () => ({{ path: "/tmp" }}) }} }};
window.Ci = {{ nsIFile: {{}} }};
</script>
<script>
{bootstrap_src}
</script>
<script>
const statusState = {{
  window: {{
    document,
    setInterval: () => 1,
    clearInterval: () => {{}},
    close: () => {{}},
  }},
  timer: null,
  refreshing: false,
}};
buildStatusWindow(statusState);
renderStatusWindow(statusState, {json.dumps(snapshot)});
window.__reflowMetrics = () => {{
  const btn = document.querySelector("footer button");
  const rect = btn.getBoundingClientRect();
  return {{
    docScrollWidth: document.documentElement.scrollWidth,
    docClientWidth: document.documentElement.clientWidth,
    bodyScrollWidth: document.body.scrollWidth,
    btnLeft: Math.round(rect.left),
    btnRight: Math.round(rect.right),
    btnWidth: Math.round(rect.width),
  }};
}};
</script>
</body>
</html>
"""

        running_srcdoc = html.escape(build_inner_doc(snapshots["running"]), quote=True)
        unavailable_srcdoc = html.escape(build_inner_doc(snapshots["unavailable"]), quote=True)
        wrapper_html = f"""<!doctype html>
<html><body style="margin:0;">
<iframe id="running" srcdoc="{running_srcdoc}" style="width:320px;height:380px;border:0;display:block;"></iframe>
<iframe id="unavailable" srcdoc="{unavailable_srcdoc}" style="width:320px;height:380px;border:0;display:block;"></iframe>
<script>
window.addEventListener("load", () => {{
  const payload = {{
    running: document.getElementById("running").contentWindow.__reflowMetrics(),
    unavailable: document.getElementById("unavailable").contentWindow.__reflowMetrics(),
  }};
  document.documentElement.dataset.metrics = JSON.stringify(payload);
}});
</script>
</body></html>
"""

        with tempfile.TemporaryDirectory() as tmp:
            wrapper_path = Path(tmp) / "reflow_check.html"
            wrapper_path.write_text(wrapper_html, encoding="utf-8")
            proc = subprocess.run(
                [
                    browser,
                    "--headless",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--virtual-time-budget=2000",
                    "--dump-dom",
                    wrapper_path.as_uri(),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )

        self.assertEqual(proc.returncode, 0, f"Headless browser failed:\n{proc.stderr}")
        match = re.search(r'data-metrics="([^"]+)"', proc.stdout)
        self.assertIsNotNone(match, "Headless browser did not emit reflow metrics")
        metrics = json.loads(html.unescape(match.group(1)))

        for name, item in metrics.items():
            with self.subTest(state=name):
                self.assertGreater(item["docClientWidth"], 0)
                self.assertLessEqual(item["docClientWidth"], 320)
                self.assertLessEqual(
                    item["docScrollWidth"],
                    item["docClientWidth"],
                    f"{name}: horizontal overflow detected ({item})",
                )
                self.assertLessEqual(
                    item["bodyScrollWidth"],
                    item["docClientWidth"],
                    f"{name}: body horizontal overflow detected ({item})",
                )
                self.assertGreater(item["btnWidth"], 0)
                self.assertGreaterEqual(item["btnLeft"], 0)
                self.assertLessEqual(
                    item["btnRight"],
                    item["docClientWidth"],
                    f"{name}: Fechar button clipped offscreen ({item})",
                )
