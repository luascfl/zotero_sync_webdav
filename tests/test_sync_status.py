import json
import shutil
import subprocess
import tempfile
import unittest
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

