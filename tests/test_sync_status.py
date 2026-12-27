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

let focusedElement = null;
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
		focus() {
			focusedElement = el;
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
			const results = [];
			for (const fn of listeners.get("click") || []) {
				results.push(fn());
			}
			return Promise.all(results);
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
	documentElement: makeElement("html"),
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
let mainWindowFocusCount = 0;
const selectedItemsCalls = [];
const selectedItemCalls = [];
const searchCalls = [];
const userLibraryID = scenario.userLibraryID !== undefined ? scenario.userLibraryID : 1;
const mainWindowAvailable = scenario.mainWindowAvailable !== false;
const useSelectItemFallback = Boolean(scenario.useSelectItemFallback);
const mockMainWindow = {
	focus() {
		mainWindowFocusCount += 1;
	},
	ZoteroPane: useSelectItemFallback
		? {
			async selectItem(id) {
				selectedItemCalls.push(id);
			},
		}
		: {
			async selectItems(ids) {
				selectedItemsCalls.push(ids);
			},
		},
};
class MockZoteroSearch {
	constructor() {
		this.libraryID = null;
		this.conditions = [];
	}
	addCondition(field, operator, value) {
		this.conditions.push({ field, operator, value });
	}
	async search() {
		searchCalls.push({
			libraryID: this.libraryID,
			conditions: this.conditions.slice(),
		});
		if (scenario.searchThrows) {
			throw new Error("Simulated search error");
		}
		return Array.isArray(scenario.searchItemIDs) ? scenario.searchItemIDs.slice() : [];
	}
}
const prefsStore = new Map();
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
		Prefs: {
			get(key) {
				return prefsStore.has(key) ? prefsStore.get(key) : "";
			},
			set(key, value) {
				prefsStore.set(key, String(value));
			},
		},
		Libraries: { userLibraryID },
		Search: MockZoteroSearch,
		getMainWindow() {
			return mainWindowAvailable ? mockMainWindow : null;
		},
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
		if (scenario.locale && typeof sandbox.setPreferredLocale === "function") {
			sandbox.setPreferredLocale(scenario.locale);
		}
		const statusState = { window: win, timer: null, refreshing: false };
		sandbox.buildStatusWindow(statusState);
		await new Promise(resolve => setImmediate(resolve));
		sandbox.renderStatusWindow(
			statusState,
			scenario.snapshot,
			scenario.nowMs !== undefined ? scenario.nowMs : Date.now()
		);
		if (scenario.clickOpenLog) {
			await statusState.openLogButton.click();
		}
		if (scenario.clickReviewDuplicates) {
			await statusState.reviewDuplicatesButton.click();
		}
		if (scenario.clickReviewTitles) {
			await statusState.reviewTitlesButton.click();
		}
		if (scenario.clickReviewNoOcr) {
			await statusState.reviewNoOcrButton.click();
		}
		if (scenario.clickDismiss) {
			await statusState.alertDismissButton.click();
		}
		if (scenario.clickLangToggle && statusState.langToggleButton) {
			await statusState.langToggleButton.click();
		}
		if (scenario.clickClose) {
			await statusState.closeButton.click();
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
			metricClasses: Object.fromEntries(
				Object.entries(statusState.metrics).map(([k, el]) => [
					k,
					el.parentNode ? el.parentNode.className : "",
				])
			),
			metricHidden: Object.fromEntries(
				Object.entries(statusState.metrics).map(([k, el]) => [
					k,
					Boolean(el.parentNode && el.parentNode.hidden),
				])
			),
			secondaryRowHidden: Boolean(statusState.summaryRowSecondary && statusState.summaryRowSecondary.hidden),
			summaryText: collectText(statusState.summarySection),
			alertHidden: statusState.alertBox.hidden,
			alertClass: statusState.alertBox.className,
			alertTitle: statusState.alertTitle.textContent,
			alertHelper: statusState.alertHelper.textContent,
			alertDismissHidden: statusState.alertDismissButton ? statusState.alertDismissButton.hidden : true,
			warningHidden: statusState.warningBox ? statusState.warningBox.hidden : true,
			warningClass: statusState.warningBox ? statusState.warningBox.className : "",
			warningTitle: statusState.warningTitle ? statusState.warningTitle.textContent : "",
			warningHelper: statusState.warningHelper ? statusState.warningHelper.textContent : "",
			politeAnnouncement: statusState.statusLiveRegion ? statusState.statusLiveRegion.textContent : "",
			alertAnnouncement: statusState.alertLiveRegion ? statusState.alertLiveRegion.textContent : "",
			readonlyHidden: statusState.readonlyNote.hidden,
			updated: statusState.updated.textContent,
			openLogDisabled: statusState.openLogButton.disabled,
			openLogHighlighted: statusState.openLogButton.classList.contains("is-highlighted"),
			openLogDataHighlighted: statusState.openLogButton.getAttribute("data-highlighted"),
			reviewDuplicatesHidden: statusState.reviewDuplicatesButton ? statusState.reviewDuplicatesButton.hidden : true,
			reviewDuplicatesLabel: statusState.reviewDuplicatesButton ? statusState.reviewDuplicatesButton.textContent : "",
			reviewDuplicatesHighlighted: statusState.reviewDuplicatesButton ? statusState.reviewDuplicatesButton.classList.contains("is-highlighted") : false,
			reviewDuplicatesDataHighlighted: statusState.reviewDuplicatesButton ? statusState.reviewDuplicatesButton.getAttribute("data-highlighted") : null,
			reviewTitlesHidden: statusState.reviewTitlesButton ? statusState.reviewTitlesButton.hidden : true,
			reviewTitlesLabel: statusState.reviewTitlesButton ? statusState.reviewTitlesButton.textContent : "",
			reviewTitlesHighlighted: statusState.reviewTitlesButton ? statusState.reviewTitlesButton.classList.contains("is-highlighted") : false,
			reviewTitlesDataHighlighted: statusState.reviewTitlesButton ? statusState.reviewTitlesButton.getAttribute("data-highlighted") : null,
			reviewNoOcrHidden: statusState.reviewNoOcrButton ? statusState.reviewNoOcrButton.hidden : true,
			reviewNoOcrLabel: statusState.reviewNoOcrButton ? statusState.reviewNoOcrButton.textContent : "",
			reviewNoOcrHighlighted: statusState.reviewNoOcrButton ? statusState.reviewNoOcrButton.classList.contains("is-highlighted") : false,
			reviewNoOcrDataHighlighted: statusState.reviewNoOcrButton ? statusState.reviewNoOcrButton.getAttribute("data-highlighted") : null,
			hasRefreshButton: Boolean(statusState.refreshButton && statusState.refreshButton.textContent === "Refresh"),
			hasCloseButton: Boolean(statusState.closeButton && statusState.closeButton.textContent === "Close"),
			focusedButton: focusedElement ? focusedElement.textContent : null,
			mainWindowFocusCount,
			selectedItemsCalls,
			selectedItemCalls,
			searchCalls,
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
                "duplicateReview": 2,
                "titleReview": 0,
                "noOcr": 0,
                "noOcrShortcuts": 0,
                "pendingImports": 1,
                "pending": 0,
                "driveDeletedTrashed": 0,
                "driveDeleteBlocked": 0,
            },
        )
        self.assertEqual(snapshot["lastError"], "Falha ao importar pending.pdf")

    def test_build_sync_status_snapshot_decouples_untagged_duplicate_blocks_from_review(self):
        block_only = zsync.build_sync_status_snapshot(
            {
                "blocked_duplicate_risk": 2,
                "review_tags_applied": 0,
            },
            "completed",
            "Sync finished",
        )
        self.assertEqual(block_only["schemaVersion"], 1)
        self.assertEqual(block_only["counts"]["duplicateBlocks"], 2)
        self.assertEqual(block_only["counts"]["duplicateReview"], 0)

        mixed = zsync.build_sync_status_snapshot(
            {
                "blocked_duplicate_risk": 3,
                "review_tags_applied": 1,
            },
            "completed",
            "Sync finished",
        )
        self.assertEqual(mixed["schemaVersion"], 1)
        self.assertEqual(mixed["counts"]["duplicateBlocks"], 3)
        self.assertEqual(mixed["counts"]["duplicateReview"], 1)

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
        self.assertIn(
            "--status-muted-text: color-mix(in srgb, CanvasText 70%, Canvas);",
            status_ui_source,
        )
        self.assertIn(
            "--status-btn-border: color-mix(in srgb, CanvasText 50%, Canvas);",
            status_ui_source,
        )
        self.assertIn("color: var(--status-muted-text);", status_ui_source)
        self.assertIn("border: 1px solid var(--status-btn-border);", status_ui_source)
        self.assertIn("@media (forced-colors: active)", status_ui_source)
        self.assertIn("--status-muted-text: CanvasText;", status_ui_source)
        self.assertIn("--status-btn-border: ButtonBorder;", status_ui_source)
        self.assertNotIn("color: GrayText;", status_ui_source)
        self.assertIn("h1, p {", status_ui_source)
        self.assertIn("margin: 0;", status_ui_source)
        self.assertNotIn("#6a6a6a", status_ui_source)

    def test_read_snapshot_classifies_missing_unreadable_and_invalid_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)

            missing = self._run_status_harness(home, {"mode": "readSnapshot"})["snapshot"]
            self.assertEqual(missing["state"], "unavailable")
            self.assertEqual(missing["reason"], "missing")
            self.assertIn("has not been created", missing["message"])
            self.assertNotIn("ENOENT", missing["message"])

            status_file = home / ".cache" / "zotero_sync_webdav" / "sync_status.json"
            status_file.parent.mkdir(parents=True)
            status_file.write_text("{invalid json", encoding="utf-8")

            invalid = self._run_status_harness(home, {"mode": "readSnapshot"})["snapshot"]
            self.assertEqual(invalid["state"], "unavailable")
            self.assertEqual(invalid["reason"], "invalid")
            self.assertIn("invalid or incomplete data", invalid["message"])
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
            self.assertIn("Could not read", unreadable["message"])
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

        self.assertEqual(rendered["title"], "Synchronization interrupted")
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
                "titleReview": "0",
                "driveDeletedTrashed": "0",
                "driveDeleteBlocked": "0",
                "noOcr": "0",
            },
        )
        for label in (
            "Added",
            "Existing",
            "Pending",
            "Queue",
            "Errors",
            "Duplicate blocks",
            "Reviews",
            "Duplicate groups",
        ):
            self.assertIn(label, rendered["summaryText"])
        for hidden_label in (
            "Moved to trash",
            "Blocked deletes",
            "Title reviews",
            "No OCR",
        ):
            self.assertNotIn(hidden_label, rendered["summaryText"])
        self.assertFalse(rendered["secondaryRowHidden"])
        self.assertFalse(rendered["alertHidden"])
        self.assertIn("Last error: Falha ao importar pending.pdf", rendered["alertTitle"])
        self.assertTrue(rendered["hasRefreshButton"])
        self.assertTrue(rendered["hasCloseButton"])
        self.assertFalse(rendered["openLogDisabled"])
        self.assertTrue(rendered["openLogHighlighted"])
        self.assertEqual(rendered["openLogDataHighlighted"], "true")
        self.assertEqual(rendered["closedCount"], 1)

    def test_render_status_window_highlights_open_log_on_failed_or_last_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            now_ms = 1797420660000  # 2026-12-16T11:31:00Z

            failed_without_error = {
                "state": "failed",
                "stage": "Erro fatal",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 2, "total": 10},
                "counts": {"errors": 1},
            }
            rendered_failed = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": failed_without_error, "nowMs": now_ms},
            )
            self.assertTrue(rendered_failed["openLogHighlighted"])
            self.assertEqual(rendered_failed["openLogDataHighlighted"], "true")

            running_with_error = {
                "state": "running",
                "stage": "Processando PDFs",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 5, "total": 10},
                "counts": {"errors": 1},
                "lastError": "Falha ao gravar anexo no WebDAV",
            }
            rendered_running_err = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": running_with_error, "nowMs": now_ms},
            )
            self.assertTrue(rendered_running_err["openLogHighlighted"])
            self.assertEqual(rendered_running_err["openLogDataHighlighted"], "true")

    def test_missing_log_transient_notice_persists_until_dismissed_or_resolved(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to test bootstrap.js status window")
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            status_file = home / ".cache" / "zotero_sync_webdav" / "sync_status.json"
            status_file.parent.mkdir(parents=True)
            status_file.write_text(
                json.dumps({
                    "state": "completed",
                    "stage": "Sincronização finalizada",
                    "updatedAt": "2026-12-16T11:30:00Z",
                    "progress": {"processed": 10, "total": 10},
                    "counts": {"added": 1, "existing": 9},
                }),
                encoding="utf-8",
            )
            logs_dir = home / ".cache" / "zotero_sync_webdav" / "logs"

            script = textwrap.dedent(
                """
                const assert = require("assert");
                const fs = require("fs");
                const vm = require("vm");

                const bootstrapPath = process.argv[1];
                const homeDir = process.argv[2];
                const statusPath = process.argv[3];
                const logsDir = process.argv[4];

                let currentNowMs = 1797420660000;
                const RealDate = Date;
                class FakeDate extends RealDate {
                    constructor(...args) {
                        if (args.length === 0) super(currentNowMs);
                        else super(...args);
                    }
                    static now() { return currentNowMs; }
                }

                let focusedElement = null;
                function makeElement(tagName) {
                    const attrs = new Map();
                    const listeners = new Map();
                    const el = {
                        tagName: String(tagName || "").toUpperCase(),
                        id: "",
                        className: "",
                        _textContent: "",
                        textWrites: [],
                        hidden: false,
                        disabled: false,
                        type: "",
                        max: 0,
                        value: 0,
                        children: [],
                        parentNode: null,
                        style: {},
                        get textContent() { return this._textContent; },
                        set textContent(v) { this._textContent = String(v); this.textWrites.push(this._textContent); },
                        get firstChild() { return this.children[0] || null; },
                        appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
                        remove() {
                            if (this.parentNode) {
                                this.parentNode.children = this.parentNode.children.filter(c => c !== this);
                                this.parentNode = null;
                            }
                        },
                        setAttribute(n, v) { attrs.set(n, String(v)); },
                        getAttribute(n) { return attrs.has(n) ? attrs.get(n) : null; },
                        hasAttribute(n) { return attrs.has(n); },
                        removeAttribute(n) { attrs.delete(n); },
                        focus() { focusedElement = el; },
                        classList: {
                            toggle(cls, force) {
                                const parts = new Set(String(el.className || "").split(/\\s+/).filter(Boolean));
                                const shouldAdd = force === undefined ? !parts.has(cls) : Boolean(force);
                                if (shouldAdd) parts.add(cls); else parts.delete(cls);
                                el.className = Array.from(parts).join(" ");
                                return shouldAdd;
                            },
                            contains(cls) { return String(el.className || "").split(/\\s+/).includes(cls); },
                        },
                        addEventListener(type, fn) {
                            if (!listeners.has(type)) listeners.set(type, []);
                            listeners.get(type).push(fn);
                        },
                        click() { for (const fn of listeners.get("click") || []) fn(); },
                    };
                    return el;
                }

                const fileActions = [];
                function makeNsIFile(initialPath) {
                    let currentPath = initialPath;
                    return {
                        get path() { return currentPath; },
                        initWithPath(p) { currentPath = p; },
                        exists() {
                            try { fs.statSync(currentPath); return true; }
                            catch (_e) { return false; }
                        },
                        launch() { fileActions.push({ action: "launch", path: currentPath }); },
                        reveal() { fileActions.push({ action: "reveal", path: currentPath }); },
                    };
                }

                const head = makeElement("head");
                const body = makeElement("body");
                const doc = {
                    documentElement: makeElement("html"),
                    title: "",
                    head,
                    body,
                    createElement: makeElement,
                    getElementById() { return null; },
                };
                let pollFn = null;
                const win = {
                    document: doc,
                    setInterval(fn) { pollFn = fn; return 1; },
                    clearInterval() {},
                    close() {},
                };
                const sandbox = {
                    console, Map, Set, Number, Error, JSON, String, Array, Boolean, Math,
                    Date: FakeDate,
                    Ci: { nsIFile: "nsIFile" },
                    Cc: { "@mozilla.org/file/local;1": { createInstance: () => makeNsIFile("") } },
                    Services: { dirsvc: { get: () => makeNsIFile(homeDir) } },
                    Zotero: {
                        debug() {},
                        logError() {},
                        File: {
                            pathToFile: (p) => makeNsIFile(p),
                            async getContentsAsync(p) { return fs.readFileSync(p, "utf8"); },
                        },
                    },
                };
                vm.createContext(sandbox);
                vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });

                (async () => {
                    const statusState = { window: win, timer: null, refreshing: false };
                    sandbox.buildStatusWindow(statusState);

                    // Dismiss button metadata & WCAG 4.1.2 / single role="alert" invariant.
                    assert.strictEqual(statusState.alertDismissButton.tagName, "BUTTON");
                    assert.strictEqual(statusState.alertDismissButton.type, "button");
                    assert.strictEqual(statusState.alertDismissButton.getAttribute("aria-label"), "Dismiss notice");
                    assert.strictEqual(statusState.alertBox.getAttribute("role"), null);

                    // Edge case: trigger and dismiss before first snapshot loads (lastSnapshot === null).
                    assert.strictEqual(statusState.lastSnapshot, null);
                    statusState.openLogButton.click();
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, false);
                    assert(statusState.alertLiveRegion.textContent.includes("Daily log unavailable."));

                    focusedElement = statusState.alertDismissButton;
                    statusState.alertDismissButton.click();
                    assert.strictEqual(statusState.transientNotice, null);
                    assert.strictEqual(statusState.alertBox.hidden, true);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);
                    assert.strictEqual(statusState.alertLiveRegion.textContent, "");
                    assert.strictEqual(focusedElement, statusState.openLogButton);

                    // Allow initial snapshot load to complete.
                    await new Promise(r => setImmediate(r));
                    assert.strictEqual(statusState.alertBox.hidden, true);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);

                    // Click Abrir log while logs directory does not exist.
                    statusState.openLogButton.click();
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, false);
                    assert.strictEqual(statusState.alertTitle.textContent, "Daily log unavailable.");
                    assert(statusState.alertLiveRegion.textContent.includes("Daily log unavailable."));
                    const writesAfterClick = statusState.alertLiveRegion.textWrites.length;

                    // Update snapshot metrics and run polling cycles well past 8000ms: notice must persist without re-announcing.
                    fs.writeFileSync(statusPath, JSON.stringify({
                        state: "completed",
                        stage: "Sincronização finalizada",
                        updatedAt: "2026-12-16T11:30:02Z",
                        progress: { processed: 12, total: 12 },
                        counts: { added: 3, existing: 9 },
                    }));
                    currentNowMs += 2000;
                    await pollFn();
                    assert.strictEqual(statusState.metrics.added.textContent, "3");
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, false);
                    assert.strictEqual(statusState.alertTitle.textContent, "Daily log unavailable.");
                    assert.strictEqual(statusState.alertLiveRegion.textWrites.length, writesAfterClick);

                    currentNowMs += 10000;
                    await pollFn();
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, false);
                    assert.strictEqual(statusState.alertTitle.textContent, "Daily log unavailable.");
                    assert.strictEqual(statusState.alertLiveRegion.textWrites.length, writesAfterClick);

                    // Dismissing when openLogButton is hidden falls back to focusing refreshButton.
                    statusState.openLogButton.hidden = true;
                    focusedElement = statusState.alertDismissButton;
                    statusState.alertDismissButton.click();
                    assert.strictEqual(statusState.transientNotice, null);
                    assert.strictEqual(statusState.alertBox.hidden, true);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);
                    assert.strictEqual(statusState.alertLiveRegion.textContent, "");
                    assert.strictEqual(focusedElement, statusState.refreshButton);
                    statusState.openLogButton.hidden = false;

                    // Underlying snapshot alert (lastError) hides dismiss button and is revealed when notice is dismissed.
                    fs.writeFileSync(statusPath, JSON.stringify({
                        state: "failed",
                        stage: "Processando PDFs",
                        updatedAt: "2026-12-16T11:30:12Z",
                        lastError: "Falha ao importar pending.pdf",
                        progress: { processed: 5, total: 10 },
                        counts: { added: 1, existing: 4, errors: 1 },
                    }));
                    currentNowMs += 2000;
                    await pollFn();
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);
                    assert(statusState.alertTitle.textContent.includes("Falha ao importar pending.pdf"));

                    statusState.openLogButton.click();
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, false);
                    assert.strictEqual(statusState.alertTitle.textContent, "Daily log unavailable.");

                    focusedElement = statusState.alertDismissButton;
                    statusState.alertDismissButton.click();
                    assert.strictEqual(statusState.transientNotice, null);
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);
                    assert(statusState.alertTitle.textContent.includes("Falha ao importar pending.pdf"));
                    assert.strictEqual(focusedElement, statusState.openLogButton);

                    // Recovery from unavailable -> running clears transientNotice automatically.
                    fs.unlinkSync(statusPath);
                    currentNowMs += 2000;
                    await pollFn();
                    assert.strictEqual(statusState.lastSnapshot.state, "unavailable");
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);

                    statusState.openLogButton.click();
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, false);
                    assert.strictEqual(statusState.alertTitle.textContent, "Daily log unavailable.");

                    fs.writeFileSync(statusPath, JSON.stringify({
                        state: "running",
                        stage: "Processando PDFs",
                        updatedAt: new RealDate(currentNowMs + 2000).toISOString(),
                        progress: { processed: 1, total: 5 },
                        counts: { added: 1, existing: 0 },
                    }));
                    currentNowMs += 2000;
                    await pollFn();
                    assert.strictEqual(statusState.transientNotice, null);
                    assert.strictEqual(statusState.alertBox.hidden, true);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);

                    // Trigger missing-log notice again, then create logs dir and succeed -> clears immediately.
                    statusState.openLogButton.click();
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertDismissButton.hidden, false);
                    assert.strictEqual(statusState.alertTitle.textContent, "Daily log unavailable.");

                    fs.mkdirSync(logsDir, { recursive: true });
                    currentNowMs += 1000;
                    statusState.openLogButton.click();
                    assert.strictEqual(fileActions.length, 1);
                    assert.strictEqual(fileActions[0].action, "reveal");
                    assert.strictEqual(statusState.alertBox.hidden, true);
                    assert.strictEqual(statusState.alertDismissButton.hidden, true);
                    assert.strictEqual(statusState.transientNotice, null);
                })().catch(err => {
                    console.error(err);
                    process.exit(1);
                });
                """
            )
            proc = subprocess.run(
                [node, "-e", script, str(PLUGIN_BOOTSTRAP_PATH), str(home), str(status_file), str(logs_dir)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Transient notice test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

    def test_manual_refresh_sets_busy_state_and_announces_completion(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to test bootstrap.js status window")
        script = textwrap.dedent(
            """
            const assert = require("assert");
            const fs = require("fs");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            let doc = null;
            function makeElement(tagName) {
                const attrs = new Map();
                const listeners = new Map();
                let _disabled = false;
                const el = {
                    tagName: String(tagName || "").toUpperCase(),
                    id: "",
                    className: "",
                    _textContent: "",
                    textWrites: [],
                    hidden: false,
                    get disabled() { return _disabled; },
                    set disabled(v) {
                        _disabled = Boolean(v);
                        if (_disabled && doc && doc.activeElement === el) {
                            doc.activeElement = doc.body;
                        }
                    },
                    type: "",
                    max: 0,
                    value: 0,
                    children: [],
                    parentNode: null,
                    style: {},
                    get textContent() { return this._textContent; },
                    set textContent(v) { this._textContent = String(v); this.textWrites.push(this._textContent); },
                    get firstChild() { return this.children[0] || null; },
                    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
                    remove() {
                        if (this.parentNode) {
                            this.parentNode.children = this.parentNode.children.filter(c => c !== this);
                            this.parentNode = null;
                        }
                    },
                    setAttribute(n, v) { attrs.set(n, String(v)); },
                    getAttribute(n) { return attrs.has(n) ? attrs.get(n) : null; },
                    removeAttribute(n) { attrs.delete(n); },
                    addEventListener(type, fn) {
                        if (!listeners.has(type)) listeners.set(type, []);
                        listeners.get(type).push(fn);
                    },
                    focus() {
                        if (!_disabled && doc) {
                            doc.activeElement = el;
                        }
                    },
                    click() { for (const fn of listeners.get("click") || []) fn(); },
                };
                return el;
            }

            const head = makeElement("head");
            const body = makeElement("body");
            doc = {
                documentElement: makeElement("html"),
                title: "",
                head,
                body,
                activeElement: body,
                createElement: makeElement,
                getElementById() { return null; },
            };
            let pollFn = null;
            const win = {
                document: doc,
                setInterval(fn) { pollFn = fn; return 1; },
                clearInterval() {},
                close() {},
            };
            let pendingResolve = null;
            let holdNextRead = false;
            let failNextRead = false;
            let readCount = 0;
            const snapshot = JSON.stringify({
                state: "completed",
                stage: "Sincronização finalizada",
                updatedAt: "2026-12-16T11:30:00Z",
                progress: { processed: 10, total: 10 },
                counts: { added: 1, existing: 9 },
            });
            const sandbox = {
                console, Map, Set, Date, Number, Error, JSON, String, Array, Boolean, Math,
                Ci: { nsIFile: "nsIFile" },
                Services: { dirsvc: { get: () => ({ path: "/tmp" }) } },
                Zotero: {
                    debug() {},
                    logError() {},
                    File: {
                        getContentsAsync() {
                            readCount += 1;
                            if (failNextRead) {
                                failNextRead = false;
                                return Promise.reject(new Error("read failure"));
                            }
                            if (holdNextRead) {
                                holdNextRead = false;
                                return new Promise((resolve) => { pendingResolve = () => resolve(snapshot); });
                            }
                            return Promise.resolve(snapshot);
                        },
                    },
                },
            };
            vm.createContext(sandbox);
            vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });

            (async () => {
                const statusState = { window: win, timer: null, refreshing: false };
                sandbox.buildStatusWindow(statusState);
                await new Promise(r => setImmediate(r));

                assert.strictEqual(statusState.refreshButton.disabled, false);
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-disabled"), null);
                assert.strictEqual(statusState.refreshButton.textContent, "Refresh");
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-busy"), null);

                // Focus Atualizar and click while read is pending -> busy state active, focus preserved.
                statusState.refreshButton.focus();
                assert.strictEqual(doc.activeElement, statusState.refreshButton);
                const readsBeforeClick = readCount;
                holdNextRead = true;
                statusState.refreshButton.click();
                assert.strictEqual(readCount, readsBeforeClick + 1);
                assert.strictEqual(statusState.refreshButton.disabled, false);
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-disabled"), "true");
                assert.strictEqual(statusState.refreshButton.textContent, "Refreshing...");
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-busy"), "true");
                assert.strictEqual(doc.activeElement, statusState.refreshButton);

                // Duplicate click while busy must be ignored without starting another read or dropping focus.
                statusState.refreshButton.click();
                assert.strictEqual(readCount, readsBeforeClick + 1);
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-disabled"), "true");
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-busy"), "true");
                assert.strictEqual(doc.activeElement, statusState.refreshButton);

                // Resolve read -> button restored, focus retained, and polite confirmation announced.
                pendingResolve();
                await new Promise(r => setImmediate(r));
                assert.strictEqual(statusState.refreshButton.disabled, false);
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-disabled"), null);
                assert.strictEqual(statusState.refreshButton.textContent, "Refresh");
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-busy"), null);
                assert.strictEqual(doc.activeElement, statusState.refreshButton);
                assert.strictEqual(statusState.statusLiveRegion.textContent, "Status refreshed.");

                // Background poll with unchanged snapshot must not toggle busy or re-announce.
                const writesBeforePoll = statusState.statusLiveRegion.textWrites.length;
                await pollFn();
                assert.strictEqual(statusState.refreshButton.disabled, false);
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-disabled"), null);
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, writesBeforePoll);

                // Rejected read must still clear aria-disabled/aria-busy and restore label + focus.
                failNextRead = true;
                statusState.refreshButton.click();
                await new Promise(r => setImmediate(r));
                assert.strictEqual(statusState.refreshButton.disabled, false);
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-disabled"), null);
                assert.strictEqual(statusState.refreshButton.getAttribute("aria-busy"), null);
                assert.strictEqual(statusState.refreshButton.textContent, "Refresh");
                assert.strictEqual(doc.activeElement, statusState.refreshButton);
            })().catch(err => {
                console.error(err);
                process.exit(1);
            });
            """
        )
        proc = subprocess.run(
            [node, "-e", script, str(PLUGIN_BOOTSTRAP_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Manual refresh test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

    def test_open_status_window_enables_scrollbars_fallback(self):
        source = PLUGIN_BOOTSTRAP_PATH.read_text(encoding="utf-8")
        start = source.index("function openStatusWindow(")
        end = source.index("function installStatusMenu(", start)
        open_fn = source[start:end]
        self.assertIn("scrollbars=yes", open_fn)
        self.assertIn("width=560,height=430", open_fn)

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

        self.assertEqual(rendered["title"], "Synchronization in progress")
        self.assertFalse(rendered["progressHidden"])
        self.assertFalse(rendered["progressHasValueAttr"])
        self.assertEqual(
            rendered["progressLabel"],
            "Preparing files for synchronization...",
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

        self.assertEqual(rendered["title"], "Synchronization possibly interrupted")
        self.assertFalse(rendered["alertHidden"])
        self.assertIn("15 minutes", rendered["alertTitle"])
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

        self.assertEqual(rendered["title"], "Status unavailable")
        self.assertTrue(rendered["progressHidden"])
        self.assertTrue(rendered["summaryHidden"])
        self.assertFalse(rendered["alertHidden"])
        self.assertFalse(rendered["readonlyHidden"])
        self.assertFalse(rendered["openLogDisabled"])
        self.assertEqual(
            rendered["fileActions"],
            [{"action": "reveal", "path": str(logs_dir)}],
        )

    def test_completed_sync_with_zero_attention_counters_stays_calm(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 24, "total": 24},
                "counts": {
                    "added": 6,
                    "existing": 18,
                    "pending": 0,
                    "pendingImports": 0,
                    "errors": 0,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                },
            }
            rendered = self._run_status_harness(home, {"mode": "render", "snapshot": snapshot})

        self.assertEqual(rendered["title"], "Last synchronization completed")
        self.assertTrue(rendered["alertHidden"])
        self.assertTrue(rendered["alertDismissHidden"])
        self.assertEqual(rendered["alertTitle"], "")
        self.assertEqual(rendered["alertHelper"], "")
        for key, cls in rendered["metricClasses"].items():
            self.assertNotIn("is-warning", cls, f"metric {key} should be neutral")
            self.assertNotIn("is-error", cls, f"metric {key} should be neutral")
        self.assertIn("Last synchronization completed", rendered["politeAnnouncement"])
        self.assertNotIn("Atenção após a sincronização", rendered["politeAnnouncement"])
        self.assertEqual(rendered["alertAnnouncement"], "")

    def test_completed_sync_with_duplicate_warnings_shows_banner_and_tag_guidance(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 24, "total": 24},
                "counts": {
                    "added": 6,
                    "existing": 15,
                    "pending": 0,
                    "pendingImports": 0,
                    "errors": 0,
                    "duplicateBlocks": 1,
                    "duplicateReview": 3,
                    "duplicateGroups": 1,
                },
            }
            rendered = self._run_status_harness(home, {"mode": "render", "snapshot": snapshot})

        self.assertEqual(rendered["title"], "Synchronization completed with warnings")
        self.assertFalse(rendered["alertHidden"])
        self.assertEqual(rendered["alertClass"], "status-alert is-warning")
        self.assertTrue(rendered["alertDismissHidden"])
        self.assertEqual(rendered["alertTitle"], "Attention after synchronization")
        self.assertIn("3 items need duplicate review (1 block)", rendered["alertHelper"])
        self.assertIn("Review duplicates", rendered["alertHelper"])
        self.assertIn("1 copy-variant upload was blocked", rendered["alertHelper"])
        self.assertIn("Open log", rendered["alertHelper"])
        self.assertNotIn("pesquise a tag", rendered["alertHelper"])
        self.assertFalse(rendered["reviewDuplicatesHidden"])
        self.assertEqual(rendered["reviewDuplicatesLabel"], "Review duplicates")
        self.assertTrue(rendered["reviewDuplicatesHighlighted"])
        self.assertEqual(rendered["reviewDuplicatesDataHighlighted"], "true")
        self.assertFalse(rendered["openLogHighlighted"])
        self.assertIsNone(rendered["openLogDataHighlighted"])
        self.assertIn("is-warning", rendered["metricClasses"]["duplicateReview"])
        self.assertIn("is-warning", rendered["metricClasses"]["duplicateBlocks"])
        self.assertIn("is-warning", rendered["metricClasses"]["duplicateGroups"])
        for neutral_key in ("added", "existing", "pending", "pendingImports", "errors"):
            self.assertNotIn("is-warning", rendered["metricClasses"][neutral_key])
            self.assertNotIn("is-error", rendered["metricClasses"][neutral_key])
        self.assertIn("Synchronization completed with warnings", rendered["politeAnnouncement"])
        self.assertIn("Review duplicates", rendered["politeAnnouncement"])
        self.assertEqual(rendered["alertAnnouncement"], "")

    def test_completed_sync_with_queued_and_pending_items_shows_queue_guidance(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {
                    "added": 2,
                    "existing": 5,
                    "pending": 1,
                    "pendingImports": 2,
                    "errors": 0,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                },
            }
            rendered = self._run_status_harness(home, {"mode": "render", "snapshot": snapshot})

        self.assertEqual(rendered["title"], "Synchronization completed with warnings")
        self.assertFalse(rendered["alertHidden"])
        self.assertEqual(rendered["alertClass"], "status-alert is-warning")
        self.assertTrue(rendered["alertDismissHidden"])
        self.assertIn("2 PDFs remain queued", rendered["alertHelper"])
        self.assertIn("Zotero is open", rendered["alertHelper"])
        self.assertIn("1 item remains pending", rendered["alertHelper"])
        self.assertIn("is-warning", rendered["metricClasses"]["pendingImports"])
        self.assertIn("is-warning", rendered["metricClasses"]["pending"])
        self.assertNotIn("is-warning", rendered["metricClasses"]["duplicateReview"])

    def test_completed_sync_with_combined_warnings_and_error_emphasis(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            combined_snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 24, "total": 24},
                "counts": {
                    "added": 6,
                    "existing": 15,
                    "pending": 0,
                    "pendingImports": 2,
                    "errors": 0,
                    "duplicateBlocks": 1,
                    "duplicateReview": 3,
                    "duplicateGroups": 1,
                },
            }
            rendered = self._run_status_harness(
                home, {"mode": "render", "snapshot": combined_snapshot}
            )
            self.assertEqual(rendered["title"], "Synchronization completed with warnings")
            self.assertFalse(rendered["alertHidden"])
            self.assertEqual(rendered["alertClass"], "status-alert is-warning")
            self.assertTrue(rendered["alertDismissHidden"])
            self.assertIn("Review duplicates", rendered["alertHelper"])
            self.assertNotIn("pesquise a tag", rendered["alertHelper"])
            self.assertIn("2 PDFs remain queued", rendered["alertHelper"])
            self.assertFalse(rendered["reviewDuplicatesHidden"])
            self.assertTrue(rendered["reviewDuplicatesHighlighted"])
            self.assertFalse(rendered["openLogHighlighted"])
            self.assertIn("is-warning", rendered["metricClasses"]["pendingImports"])
            self.assertIn("is-warning", rendered["metricClasses"]["duplicateBlocks"])
            self.assertIn("is-warning", rendered["metricClasses"]["duplicateReview"])
            self.assertIn("is-warning", rendered["metricClasses"]["duplicateGroups"])

            errors_snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 5, "total": 5},
                "counts": {
                    "added": 4,
                    "existing": 0,
                    "pending": 0,
                    "pendingImports": 0,
                    "errors": 2,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                },
            }
            rendered_err = self._run_status_harness(
                home, {"mode": "render", "snapshot": errors_snapshot}
            )
            self.assertEqual(rendered_err["title"], "Synchronization completed with warnings")
            self.assertIn("is-error", rendered_err["metricClasses"]["errors"])
            self.assertNotIn("is-warning", rendered_err["metricClasses"]["errors"])
            self.assertIn("2 errors recorded", rendered_err["alertHelper"])

            groups_only_snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 5, "total": 5},
                "counts": {
                    "added": 0,
                    "existing": 5,
                    "duplicateGroups": 2,
                },
            }
            rendered_groups = self._run_status_harness(
                home, {"mode": "render", "snapshot": groups_only_snapshot}
            )
            self.assertEqual(rendered_groups["title"], "Synchronization completed with warnings")
            self.assertIn("is-warning", rendered_groups["metricClasses"]["duplicateGroups"])
            self.assertIn("2 duplicate bibliographic groups", rendered_groups["alertHelper"])

    def test_higher_priority_alerts_take_precedence_over_completed_warning(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            # 1. lastError renders in alertBox while completed-run warning guidance renders in secondary warningBox
            completed_with_error = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"added": 1, "existing": 9, "duplicateReview": 2, "pendingImports": 1},
                "lastError": "Falha temporária no WebDAV",
            }
            rendered_err = self._run_status_harness(
                home, {"mode": "render", "snapshot": completed_with_error}
            )
            self.assertFalse(rendered_err["alertHidden"])
            self.assertEqual(rendered_err["alertClass"], "status-alert is-error")
            self.assertIn("Last error: Falha temporária no WebDAV", rendered_err["alertTitle"])
            self.assertTrue(rendered_err["alertDismissHidden"])
            self.assertFalse(rendered_err["warningHidden"])
            self.assertEqual(rendered_err["warningClass"], "status-alert is-warning")
            self.assertEqual(rendered_err["warningTitle"], "Attention after synchronization")
            self.assertIn("2 items need duplicate review", rendered_err["warningHelper"])
            self.assertIn("1 PDF remains queued", rendered_err["warningHelper"])

            # 2. activeNotice (missing log click) renders in alertBox (dismissible) while warning guidance stays visible in warningBox
            completed_with_warnings = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"added": 1, "existing": 9, "duplicateReview": 2},
            }
            rendered_notice = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": completed_with_warnings, "clickOpenLog": True},
            )
            self.assertFalse(rendered_notice["alertHidden"])
            self.assertEqual(rendered_notice["alertTitle"], "Daily log unavailable.")
            self.assertFalse(rendered_notice["alertDismissHidden"])
            self.assertFalse(rendered_notice["warningHidden"])
            self.assertIn("2 items need duplicate review", rendered_notice["warningHelper"])

            # 3. stale running run with attention counts keeps stale alert precedence and hides secondary warningBox
            stale_with_attention = {
                "state": "running",
                "stage": "Processando PDFs",
                "updatedAt": "2026-12-16T11:00:00Z",
                "progress": {"processed": 5, "total": 10},
                "counts": {"added": 1, "existing": 4, "duplicateReview": 2},
            }
            rendered_stale = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": stale_with_attention, "nowMs": 1797420000000},
            )
            self.assertEqual(rendered_stale["title"], "Synchronization possibly interrupted")
            self.assertIn("15 minutes", rendered_stale["alertTitle"])
            self.assertTrue(rendered_stale["alertDismissHidden"])
            self.assertTrue(rendered_stale["warningHidden"])

            # 4. unavailable state keeps unavailable alert precedence and hides secondary warningBox
            unavailable_snapshot = {
                "state": "unavailable",
                "reason": "missing",
                "message": "O arquivo de status local ainda não foi criado pelo sincronizador.",
                "counts": {"duplicateReview": 2},
            }
            rendered_unavail = self._run_status_harness(
                home, {"mode": "render", "snapshot": unavailable_snapshot}
            )
            self.assertEqual(rendered_unavail["title"], "Status unavailable")
            self.assertIn("ainda não foi criado", rendered_unavail["alertTitle"])
            self.assertTrue(rendered_unavail["alertDismissHidden"])
            self.assertTrue(rendered_unavail["warningHidden"])

    def test_failed_snapshot_shows_bulk_delete_warning_guidance_alongside_last_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            failed_snapshot = {
                "state": "failed",
                "stage": "Synchronization failed",
                "stageKey": "stage.failed",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {
                    "added": 1,
                    "existing": 8,
                    "errors": 1,
                    "driveDeleteBlocked": 3,
                    "driveDeletedTrashed": 2,
                },
                "lastError": "Failed to import 'paper.pdf' via Zotero Desktop/WebDAV.",
                "lastErrorKey": "error.desktop_import_failed",
                "lastErrorParams": {"filename": "paper.pdf"},
            }
            rendered = self._run_status_harness(
                home, {"mode": "render", "snapshot": failed_snapshot}
            )
            self.assertEqual(rendered["title"], "Synchronization interrupted")
            self.assertFalse(rendered["alertHidden"])
            self.assertEqual(rendered["alertClass"], "status-alert is-error")
            self.assertEqual(
                rendered["alertTitle"],
                "Last error: Failed to import 'paper.pdf' via Zotero Desktop/WebDAV.",
            )
            self.assertFalse(rendered["warningHidden"])
            self.assertEqual(rendered["warningClass"], "status-alert is-warning")
            self.assertEqual(rendered["warningTitle"], "Attention after synchronization")
            self.assertIn("--confirm-bulk-drive-delete", rendered["warningHelper"])
            self.assertIn("2 items deleted on Drive were moved to Zotero Trash", rendered["warningHelper"])
            # Generic errors count line is omitted when alertBox already shows lastError.
            self.assertNotIn("1 error recorded during execution", rendered["warningHelper"])
            self.assertIn("Last error: Failed to import 'paper.pdf'", rendered["alertAnnouncement"])
            self.assertIn("--confirm-bulk-drive-delete", rendered["politeAnnouncement"])

            # Failed snapshot with only errors count (no other warnings) hides secondary warningBox.
            errors_only_failed = {
                "state": "failed",
                "stageKey": "stage.failed",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"added": 0, "existing": 9, "errors": 1},
                "lastError": "Plain text failure",
            }
            rendered_only_err = self._run_status_harness(
                home, {"mode": "render", "snapshot": errors_only_failed}
            )
            self.assertFalse(rendered_only_err["alertHidden"])
            self.assertIn("Last error: Plain text failure", rendered_only_err["alertTitle"])
            self.assertTrue(rendered_only_err["warningHidden"])
            self.assertEqual(rendered_only_err["politeAnnouncement"], "")

    def test_dismissing_transient_notice_restores_last_error_and_keeps_warning_box(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "failed",
                "stageKey": "stage.failed",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"errors": 1, "duplicateReview": 2, "noOcr": 1},
                "lastError": "Importing 'scan.pdf' did not return a Zotero key.",
                "lastErrorKey": "error.desktop_import_missing_key",
                "lastErrorParams": {"filename": "scan.pdf"},
            }
            with_notice = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": snapshot, "clickOpenLog": True},
            )
            self.assertFalse(with_notice["alertHidden"])
            self.assertEqual(with_notice["alertTitle"], "Daily log unavailable.")
            self.assertFalse(with_notice["alertDismissHidden"])
            self.assertFalse(with_notice["warningHidden"])
            self.assertIn("2 items need duplicate review", with_notice["warningHelper"])
            self.assertIn("1 PDF without searchable text", with_notice["warningHelper"])

            after_dismiss = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "clickOpenLog": True,
                    "clickDismiss": True,
                },
            )
            self.assertFalse(after_dismiss["alertHidden"])
            self.assertEqual(after_dismiss["alertClass"], "status-alert is-error")
            self.assertEqual(
                after_dismiss["alertTitle"],
                "Last error: Importing 'scan.pdf' did not return a Zotero key.",
            )
            self.assertTrue(after_dismiss["alertDismissHidden"])
            self.assertFalse(after_dismiss["warningHidden"])
            self.assertIn("2 items need duplicate review", after_dismiss["warningHelper"])
            self.assertIn("1 PDF without searchable text", after_dismiss["warningHelper"])
            self.assertIn("Last error: Importing 'scan.pdf'", after_dismiss["alertAnnouncement"])
            self.assertIn("2 items need duplicate review", after_dismiss["politeAnnouncement"])
            self.assertIn("1 PDF without searchable text", after_dismiss["politeAnnouncement"])

    def test_status_window_localizes_last_error_key_and_updates_on_locale_toggle(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "failed",
                "stageKey": "stage.failed",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 4, "total": 4},
                "counts": {"errors": 1, "driveDeleteBlocked": 1},
                "lastError": "Exceção ao importar 'tese.pdf' via Zotero Desktop.",
                "lastErrorKey": "error.desktop_import_exception",
                "lastErrorParams": {"filename": "tese.pdf"},
            }
            rendered_en = self._run_status_harness(
                home, {"mode": "render", "snapshot": snapshot}
            )
            self.assertEqual(
                rendered_en["alertTitle"],
                "Last error: Exception while importing 'tese.pdf' via Zotero Desktop.",
            )
            self.assertIn("1 Drive deletion was blocked", rendered_en["warningHelper"])

            rendered_pt = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": snapshot, "clickLangToggle": True},
            )
            self.assertEqual(
                rendered_pt["alertTitle"],
                "Último erro: Exceção ao importar 'tese.pdf' via Zotero Desktop.",
            )
            self.assertEqual(rendered_pt["warningTitle"], "Atenção após a sincronização")
            self.assertIn("1 exclusão do Drive foi bloqueada", rendered_pt["warningHelper"])

            # Backward compatibility: snapshot without lastErrorKey falls back to plain-text lastError.
            legacy_snapshot = {
                "state": "failed",
                "stage": "Synchronization failed",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 4, "total": 4},
                "counts": {"errors": 1},
                "lastError": "Legacy plain-text error",
            }
            rendered_legacy = self._run_status_harness(
                home, {"mode": "render", "snapshot": legacy_snapshot}
            )
            self.assertEqual(rendered_legacy["alertTitle"], "Last error: Legacy plain-text error")

    def test_record_sync_error_and_snapshot_carry_and_clear_error_localization_keys(self):
        stats: dict = {}
        zsync.record_sync_error(
            stats,
            "Failed to import 'doc.pdf' via Zotero Desktop/WebDAV.",
            error_key="error.desktop_import_failed",
            error_params={"filename": "doc.pdf"},
        )
        snap = zsync.build_sync_status_snapshot(stats, "failed", "Synchronization failed")
        self.assertEqual(snap["lastError"], "Failed to import 'doc.pdf' via Zotero Desktop/WebDAV.")
        self.assertEqual(snap["lastErrorKey"], "error.desktop_import_failed")
        self.assertEqual(snap["lastErrorParams"], {"filename": "doc.pdf"})

        # Subsequent plain-text error clears stale localization metadata.
        zsync.record_sync_error(stats, "Generic network timeout")
        snap_plain = zsync.build_sync_status_snapshot(stats, "failed", "Synchronization failed")
        self.assertEqual(snap_plain["lastError"], "Generic network timeout")
        self.assertNotIn("lastErrorKey", snap_plain)
        self.assertNotIn("lastErrorParams", snap_plain)

    def test_desktop_import_error_paths_emit_localized_text_and_error_keys(self):
        import zotero_i18n as i18n
        from contextlib import ExitStack

        cases = [
            (
                "none_result",
                {"return_value": None},
                "error.desktop_import_failed",
                "Failed to import 'doc1.pdf' via Zotero Desktop/WebDAV.",
                "Falha ao importar 'doc1.pdf' via Zotero Desktop/WebDAV.",
            ),
            (
                "missing_key",
                {"return_value": {"status": "ok"}},
                "error.desktop_import_missing_key",
                "Importing 'doc1.pdf' did not return a Zotero key.",
                "A importação de 'doc1.pdf' não retornou uma chave Zotero.",
            ),
            (
                "exception",
                {"side_effect": RuntimeError("bridge boom")},
                "error.desktop_import_exception",
                "Exception while importing 'doc1.pdf' via Zotero Desktop.",
                "Exceção ao importar 'doc1.pdf' via Zotero Desktop.",
            ),
        ]

        class _FakeZot:
            pass

        for label, import_mock_kwargs, expected_key, expected_en, expected_pt in cases:
            for lang, expected_msg in (("en", expected_en), ("pt-BR", expected_pt)):
                with self.subTest(case=label, lang=lang):
                    with tempfile.TemporaryDirectory() as temp_dir:
                        drive_dir = Path(temp_dir) / "drive"
                        storage_dir = Path(temp_dir) / "storage"
                        quarantine_dir = Path(temp_dir) / "quarantine"
                        status_file = Path(temp_dir) / "sync_status.json"
                        drive_dir.mkdir()
                        storage_dir.mkdir()
                        quarantine_dir.mkdir()
                        (drive_dir / "doc1.pdf").write_bytes(b"%PDF-1.4\nhello\n%%EOF\n")

                        notified_bodies: list[str] = []

                        def capture_notify(stats, log_path, outcome=None):
                            notified_bodies.append(
                                zsync.build_completion_notification_body(
                                    stats, log_path, outcome=outcome
                                )
                            )

                        i18n.set_lang(lang)
                        try:
                            with ExitStack() as stack:
                                for p in (
                                    patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
                                    patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                                    patch.object(zsync, "QUARANTINE_DIR", str(quarantine_dir)),
                                    patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)),
                                    patch.object(zsync, "HASH_CACHE", {}),
                                    patch.object(zsync, "ensure_single_instance"),
                                    patch.object(zsync, "purge_quarantine"),
                                    patch.object(zsync, "purge_old_logs"),
                                    patch.object(zsync, "preflight_checks", return_value=[]),
                                    patch.object(zsync, "preprocess_drive_duplicate_folders"),
                                    patch.object(zsync, "check_environment_requirements"),
                                    patch.object(zsync, "connect_zotero_client", return_value=_FakeZot()),
                                    patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})),
                                    patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                                    patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                                    patch.object(zsync, "collect_all_bibliographic_items", return_value=[]),
                                    patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                                    patch.object(zsync, "fetch_zotero_collections", return_value=[]),
                                    patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
                                    patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                                    patch.object(zsync, "ensure_unified_vault_collection_directories"),
                                    patch.object(zsync, "ensure_desktop_recognizer_available", return_value=True),
                                    patch.object(zsync, "import_attachment_via_desktop", **import_mock_kwargs),
                                    patch.object(zsync, "reconcile_drive_collection_paths"),
                                    patch.object(zsync, "probe_pdf_content_read", return_value=True),
                                    patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
                                    patch.object(zsync, "clear_stale_review_duplicate_tags"),
                                    patch.object(zsync, "materialize_zotero_attachments_to_drive"),
                                    patch.object(zsync, "prune_superseded_collections", return_value=False),
                                    patch.object(zsync, "web_cache_enabled", return_value=False),
                                    patch.object(zsync, "write_folder_ledger_if_clean"),
                                    patch.object(zsync, "apply_run_events_to_stats"),
                                    patch.object(zsync, "update_pending_import_queue_files"),
                                    patch.object(zsync, "send_completion_notification", side_effect=capture_notify),
                                ):
                                    stack.enter_context(p)
                                with self.assertRaises(SystemExit) as exit_cm:
                                    zsync.run_sync_mode(
                                        notification_policy={
                                            "announce_start": False,
                                            "progress": False,
                                            "completion": True,
                                        }
                                    )
                        finally:
                            i18n.set_lang(None)

                        self.assertEqual(exit_cm.exception.code, 1)
                        snapshot = json.loads(status_file.read_text(encoding="utf-8"))
                        self.assertEqual(snapshot["state"], "failed")
                        self.assertEqual(snapshot["lastError"], expected_msg)
                        self.assertEqual(snapshot["lastErrorKey"], expected_key)
                        self.assertEqual(snapshot["lastErrorParams"], {"filename": "doc1.pdf"})
                        self.assertEqual(len(notified_bodies), 1)
                        self.assertIn(expected_msg, notified_bodies[0])

    def test_status_window_styles_include_dark_and_forced_colors_metric_emphasis(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-18T14:32:10Z",
                "progress": {"processed": 1, "total": 1},
                "counts": {"duplicateReview": 1},
            }
            rendered = self._run_status_harness(home, {"mode": "render", "snapshot": snapshot})

        css = rendered["styleText"]
        self.assertIn(".status-metric.is-warning", css)
        self.assertIn(".status-metric.is-error", css)
        dark_idx = css.index("@media (prefers-color-scheme: dark)")
        forced_idx = css.index("@media (forced-colors: active)")
        self.assertIn(".status-metric.is-warning", css[dark_idx:forced_idx])
        self.assertIn(".status-metric.is-error", css[dark_idx:forced_idx])
        self.assertIn(".status-metric.is-warning", css[forced_idx:])
        self.assertIn(".status-metric.is-error", css[forced_idx:])

    def test_review_duplicates_button_visibility_and_highlight_priority(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            now_ms = 1797420660000  # 2026-12-16T11:31:00Z

            # 1. Hidden when duplicateReview and duplicateBlocks are both zero
            calm = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {"added": 5, "duplicateReview": 0, "duplicateBlocks": 0},
                    },
                },
            )
            self.assertTrue(calm["reviewDuplicatesHidden"])
            self.assertFalse(calm["reviewDuplicatesHighlighted"])
            self.assertFalse(calm["openLogHighlighted"])

            # 2. Hidden when status is unavailable even if counts contain duplicates
            unavail = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "unavailable",
                        "reason": "missing",
                        "counts": {"duplicateReview": 2, "duplicateBlocks": 1},
                    },
                },
            )
            self.assertTrue(unavail["reviewDuplicatesHidden"])
            self.assertFalse(unavail["reviewDuplicatesHighlighted"])
            self.assertFalse(unavail["openLogHighlighted"])

            # 3. Block-only (duplicateBlocks > 0, duplicateReview == 0) hides Review duplicates and highlights Open log
            blocks_only = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {"duplicateBlocks": 2, "duplicateReview": 0},
                    },
                },
            )
            self.assertTrue(blocks_only["reviewDuplicatesHidden"])
            self.assertFalse(blocks_only["reviewDuplicatesHighlighted"])
            self.assertIsNone(blocks_only["reviewDuplicatesDataHighlighted"])
            self.assertTrue(blocks_only["openLogHighlighted"])
            self.assertEqual(blocks_only["openLogDataHighlighted"], "true")
            self.assertIn("is-warning", blocks_only["metricClasses"]["duplicateBlocks"])
            self.assertIn("2 copy-variant uploads were blocked", blocks_only["alertHelper"])
            self.assertIn("Open log", blocks_only["alertHelper"])
            self.assertNotIn("Review duplicates", blocks_only["alertHelper"])

            # 3b. Block-only in PT-BR directs user to Abrir log
            blocks_only_pt = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "locale": "pt-BR",
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {"duplicateBlocks": 1, "duplicateReview": 0},
                    },
                },
            )
            self.assertTrue(blocks_only_pt["reviewDuplicatesHidden"])
            self.assertTrue(blocks_only_pt["openLogHighlighted"])
            self.assertIn("1 envio de cópia foi bloqueado", blocks_only_pt["alertHelper"])
            self.assertIn("Abrir log", blocks_only_pt["alertHelper"])
            self.assertNotIn("Revisar duplicatas", blocks_only_pt["alertHelper"])

            # 3c. Mixed (duplicateReview > 0 and duplicateBlocks > 0) keeps Review duplicates highlighted and mentions both
            mixed_dup = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {"duplicateBlocks": 2, "duplicateReview": 1},
                    },
                },
            )
            self.assertFalse(mixed_dup["reviewDuplicatesHidden"])
            self.assertTrue(mixed_dup["reviewDuplicatesHighlighted"])
            self.assertFalse(mixed_dup["openLogHighlighted"])
            self.assertIn("is-warning", mixed_dup["metricClasses"]["duplicateBlocks"])
            self.assertIn("is-warning", mixed_dup["metricClasses"]["duplicateReview"])
            self.assertIn("Review duplicates", mixed_dup["alertHelper"])
            self.assertIn("2 copy-variant uploads were blocked", mixed_dup["alertHelper"])
            self.assertIn("Open log", mixed_dup["alertHelper"])

            # 3d. Combined blocks + duplicate groups (duplicateReview == 0) in EN shows both guidance lines (plural)
            blocks_and_groups_en = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {
                            "duplicateBlocks": 2,
                            "duplicateGroups": 3,
                            "duplicateReview": 0,
                        },
                    },
                },
            )
            self.assertTrue(blocks_and_groups_en["reviewDuplicatesHidden"])
            self.assertFalse(blocks_and_groups_en["reviewDuplicatesHighlighted"])
            self.assertTrue(blocks_and_groups_en["openLogHighlighted"])
            self.assertIn("is-warning", blocks_and_groups_en["metricClasses"]["duplicateBlocks"])
            self.assertIn("is-warning", blocks_and_groups_en["metricClasses"]["duplicateGroups"])
            self.assertIn(
                "2 copy-variant uploads were blocked",
                blocks_and_groups_en["alertHelper"],
            )
            self.assertIn(
                "3 duplicate bibliographic groups detected",
                blocks_and_groups_en["alertHelper"],
            )
            self.assertNotIn("Review duplicates", blocks_and_groups_en["alertHelper"])

            # 3e. Combined blocks + duplicate groups (duplicateReview == 0) in PT-BR shows both guidance lines (singular)
            blocks_and_groups_pt = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "locale": "pt-BR",
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {
                            "duplicateBlocks": 1,
                            "duplicateGroups": 1,
                            "duplicateReview": 0,
                        },
                    },
                },
            )
            self.assertTrue(blocks_and_groups_pt["reviewDuplicatesHidden"])
            self.assertFalse(blocks_and_groups_pt["reviewDuplicatesHighlighted"])
            self.assertTrue(blocks_and_groups_pt["openLogHighlighted"])
            self.assertIn("is-warning", blocks_and_groups_pt["metricClasses"]["duplicateBlocks"])
            self.assertIn("is-warning", blocks_and_groups_pt["metricClasses"]["duplicateGroups"])
            self.assertIn(
                "1 envio de cópia foi bloqueado",
                blocks_and_groups_pt["alertHelper"],
            )
            self.assertIn(
                "1 grupo bibliográfico duplicado detectado",
                blocks_and_groups_pt["alertHelper"],
            )
            self.assertNotIn("Revisar duplicatas", blocks_and_groups_pt["alertHelper"])

            # 3f. When duplicateReview > 0 with duplicateBlocks > 0 and duplicateGroups > 0, dup_groups guidance stays suppressed
            all_three_dup = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {
                            "duplicateBlocks": 1,
                            "duplicateGroups": 2,
                            "duplicateReview": 1,
                        },
                    },
                },
            )
            self.assertFalse(all_three_dup["reviewDuplicatesHidden"])
            self.assertTrue(all_three_dup["reviewDuplicatesHighlighted"])
            self.assertFalse(all_three_dup["openLogHighlighted"])
            self.assertIn("Review duplicates", all_three_dup["alertHelper"])
            self.assertIn(
                "1 copy-variant upload was blocked",
                all_three_dup["alertHelper"],
            )
            self.assertNotIn(
                "duplicate bibliographic",
                all_three_dup["alertHelper"],
            )

            # 4. Shown and highlighted during active running sync with duplicateReview > 0
            running_dup = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "running",
                        "stage": "Processando PDFs",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 10},
                        "counts": {"duplicateReview": 1},
                    },
                },
            )
            self.assertFalse(running_dup["reviewDuplicatesHidden"])
            self.assertTrue(running_dup["reviewDuplicatesHighlighted"])
            self.assertFalse(running_dup["openLogHighlighted"])

            # 5. Urgent states (stale, failed, lastError) keep Abrir log priority without duplicate highlight
            for label, snap, snap_now in (
                (
                    "stale",
                    {
                        "state": "running",
                        "stage": "Processando PDFs",
                        "updatedAt": "2026-12-16T11:00:00Z",
                        "progress": {"processed": 5, "total": 10},
                        "counts": {"duplicateReview": 2},
                    },
                    1797420000000,
                ),
                (
                    "failed",
                    {
                        "state": "failed",
                        "stage": "Erro fatal",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 2, "total": 10},
                        "counts": {"duplicateReview": 2},
                    },
                    now_ms,
                ),
                (
                    "lastError",
                    {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 10, "total": 10},
                        "counts": {"duplicateReview": 2},
                        "lastError": "Falha temporária no WebDAV",
                    },
                    now_ms,
                ),
            ):
                with self.subTest(urgent=label):
                    res = self._run_status_harness(
                        home, {"mode": "render", "snapshot": snap, "nowMs": snap_now}
                    )
                    self.assertFalse(res["reviewDuplicatesHidden"])
                    self.assertFalse(res["reviewDuplicatesHighlighted"])
                    self.assertIsNone(res["reviewDuplicatesDataHighlighted"])
                    self.assertTrue(res["openLogHighlighted"])
                    self.assertEqual(res["openLogDataHighlighted"], "true")

    def test_completed_log_directed_warnings_highlight_open_log_button(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            now_ms = 1797420660000

            for label, counts in (
                ("errors", {"errors": 2}),
                ("pending", {"pending": 1}),
                ("duplicateGroups", {"duplicateGroups": 3}),
            ):
                with self.subTest(warning=label):
                    rendered = self._run_status_harness(
                        home,
                        {
                            "mode": "render",
                            "nowMs": now_ms,
                            "snapshot": {
                                "state": "completed",
                                "stage": "Sincronização finalizada",
                                "updatedAt": "2026-12-16T11:30:00Z",
                                "progress": {"processed": 5, "total": 5},
                                "counts": counts,
                            },
                        },
                    )
                    self.assertTrue(rendered["reviewDuplicatesHidden"])
                    self.assertFalse(rendered["reviewDuplicatesHighlighted"])
                    self.assertTrue(rendered["openLogHighlighted"])
                    self.assertEqual(rendered["openLogDataHighlighted"], "true")

            # pendingImports alone does not direct users to the daily log
            queue_only = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        "state": "completed",
                        "stage": "Sincronização finalizada",
                        "updatedAt": "2026-12-16T11:30:00Z",
                        "progress": {"processed": 5, "total": 5},
                        "counts": {"pendingImports": 2},
                    },
                },
            )
            self.assertTrue(queue_only["reviewDuplicatesHidden"])
            self.assertFalse(queue_only["openLogHighlighted"])
            self.assertIsNone(queue_only["openLogDataHighlighted"])

    def test_review_duplicates_click_searches_tag_focuses_main_window_and_selects_items(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"duplicateReview": 2},
            }

            # Standard ZoteroPane.selectItems path
            rendered = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "userLibraryID": 42,
                    "searchItemIDs": [101, 202],
                    "clickReviewDuplicates": True,
                },
            )
            self.assertEqual(
                rendered["searchCalls"],
                [
                    {
                        "libraryID": 42,
                        "conditions": [
                            {
                                "field": "tag",
                                "operator": "is",
                                "value": zsync.REVIEW_DUPLICATE_TAG,
                            }
                        ],
                    }
                ],
            )
            self.assertEqual(rendered["mainWindowFocusCount"], 1)
            self.assertEqual(rendered["selectedItemsCalls"], [[101, 202]])
            self.assertEqual(rendered["selectedItemCalls"], [])
            self.assertTrue(rendered["alertDismissHidden"])
            self.assertIn("2 items selected in Zotero", rendered["politeAnnouncement"])
            self.assertEqual(rendered["alertAnnouncement"], "")

            # ZoteroPane.selectItem fallback path
            fallback = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "userLibraryID": 7,
                    "searchItemIDs": [303],
                    "useSelectItemFallback": True,
                    "clickReviewDuplicates": True,
                },
            )
            self.assertEqual(fallback["mainWindowFocusCount"], 1)
            self.assertEqual(fallback["selectedItemsCalls"], [])
            self.assertEqual(fallback["selectedItemCalls"], [303])
            self.assertIn("1 item selected in Zotero", fallback["politeAnnouncement"])

    def test_review_duplicates_click_empty_search_and_unavailable_pane_show_dismissible_notices(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"duplicateReview": 2},
            }

            # Empty search results -> dismissible warning notice mentioning REVIEW_DUPLICATE_TAG
            empty_result = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "searchItemIDs": [],
                    "clickReviewDuplicates": True,
                },
            )
            self.assertEqual(empty_result["mainWindowFocusCount"], 0)
            self.assertEqual(empty_result["selectedItemsCalls"], [])
            self.assertFalse(empty_result["alertHidden"])
            self.assertEqual(empty_result["alertClass"], "status-alert is-warning")
            self.assertFalse(empty_result["alertDismissHidden"])
            self.assertIn(zsync.REVIEW_DUPLICATE_TAG, empty_result["alertHelper"])
            self.assertIn(zsync.REVIEW_DUPLICATE_TAG, empty_result["alertAnnouncement"])

            # Dismissing returns focus to Revisar duplicatas button and restores completed warning
            dismissed = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "searchItemIDs": [],
                    "clickReviewDuplicates": True,
                    "clickDismiss": True,
                },
            )
            self.assertEqual(dismissed["focusedButton"], "Review duplicates")
            self.assertTrue(dismissed["alertDismissHidden"])
            self.assertEqual(dismissed["alertTitle"], "Attention after synchronization")

            # Unavailable main Zotero pane -> dismissible warning notice
            unavailable_pane = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "mainWindowAvailable": False,
                    "searchItemIDs": [101],
                    "clickReviewDuplicates": True,
                },
            )
            self.assertEqual(unavailable_pane["searchCalls"], [])
            self.assertFalse(unavailable_pane["alertHidden"])
            self.assertEqual(unavailable_pane["alertClass"], "status-alert is-warning")
            self.assertFalse(unavailable_pane["alertDismissHidden"])
            self.assertIn("main Zotero window", unavailable_pane["alertHelper"])
            self.assertIn("main Zotero window", unavailable_pane["alertAnnouncement"])

    def test_publish_sync_status_writes_title_review_count(self):
        cases = [
            (
                "needed_greater",
                {"title_review_needed": 4, "title_review_tags_applied": 2},
                4,
            ),
            (
                "tags_applied_greater",
                {"title_review_needed": 1, "title_review_tags_applied": 3},
                3,
            ),
            (
                "missing_title_review_stats",
                {"added": 1},
                0,
            ),
        ]
        for label, stats, expected in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as temp_dir:
                    status_file = Path(temp_dir) / "sync_status.json"
                    with patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)):
                        zsync.publish_sync_status(stats, "completed", "Sincronização finalizada")
                    snapshot = json.loads(status_file.read_text(encoding="utf-8"))
                self.assertEqual(snapshot["schemaVersion"], 1)
                self.assertEqual(snapshot["counts"]["titleReview"], expected)

    def test_completed_sync_with_title_review_only_shows_warning_and_button(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            now_ms = 1797420660000
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 5, "total": 5},
                "counts": {
                    "added": 2,
                    "existing": 3,
                    "errors": 0,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                    "titleReview": 2,
                    "pendingImports": 0,
                    "pending": 0,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": now_ms, "snapshot": snapshot},
            )

        self.assertEqual(rendered["title"], "Synchronization completed with warnings")
        self.assertEqual(rendered["metrics"]["titleReview"], "2")
        self.assertIn("is-warning", rendered["metricClasses"]["titleReview"])
        self.assertFalse(rendered["alertHidden"])
        self.assertEqual(rendered["alertClass"], "status-alert is-warning")
        self.assertEqual(rendered["alertTitle"], "Attention after synchronization")
        self.assertIn("2 items need title review", rendered["alertHelper"])
        self.assertIn("Review titles", rendered["alertHelper"])
        self.assertTrue(rendered["reviewDuplicatesHidden"])
        self.assertFalse(rendered["reviewTitlesHidden"])
        self.assertEqual(rendered["reviewTitlesLabel"], "Review titles")
        self.assertTrue(rendered["reviewTitlesHighlighted"])
        self.assertEqual(rendered["reviewTitlesDataHighlighted"], "true")
        self.assertFalse(rendered["openLogHighlighted"])

    def test_completed_sync_with_duplicates_and_titles_shows_both_guidance_and_buttons(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            now_ms = 1797420660000
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 8, "total": 8},
                "counts": {
                    "duplicateReview": 1,
                    "titleReview": 1,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": now_ms, "snapshot": snapshot},
            )
            self.assertEqual(rendered["title"], "Synchronization completed with warnings")
            self.assertIn("1 item needs duplicate review", rendered["alertHelper"])
            self.assertIn("1 item needs title review", rendered["alertHelper"])
            self.assertEqual(len(rendered["alertHelper"].splitlines()), 2)
            self.assertFalse(rendered["reviewDuplicatesHidden"])
            self.assertFalse(rendered["reviewTitlesHidden"])
            self.assertTrue(rendered["reviewDuplicatesHighlighted"])
            self.assertFalse(rendered["reviewTitlesHighlighted"])
            self.assertFalse(rendered["openLogHighlighted"])

            # Urgent error state keeps Abrir log highlighted ahead of both review buttons
            urgent = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        **snapshot,
                        "state": "failed",
                        "lastError": "Falha no WebDAV",
                    },
                },
            )
            self.assertFalse(urgent["reviewDuplicatesHidden"])
            self.assertFalse(urgent["reviewTitlesHidden"])
            self.assertFalse(urgent["reviewDuplicatesHighlighted"])
            self.assertFalse(urgent["reviewTitlesHighlighted"])
            self.assertTrue(urgent["openLogHighlighted"])

    def test_review_titles_click_searches_tag_selects_items_and_handles_empty_or_unavailable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"titleReview": 2},
            }

            # Standard ZoteroPane.selectItems path
            rendered = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "userLibraryID": 42,
                    "searchItemIDs": [501, 602],
                    "clickReviewTitles": True,
                },
            )
            self.assertEqual(
                rendered["searchCalls"],
                [
                    {
                        "libraryID": 42,
                        "conditions": [
                            {
                                "field": "tag",
                                "operator": "is",
                                "value": zsync.REVIEW_TITLE_TAG,
                            }
                        ],
                    }
                ],
            )
            self.assertEqual(rendered["mainWindowFocusCount"], 1)
            self.assertEqual(rendered["selectedItemsCalls"], [[501, 602]])
            self.assertTrue(rendered["alertDismissHidden"])
            self.assertIn("2 items selected in Zotero for title review.", rendered["politeAnnouncement"])
            self.assertEqual(rendered["alertAnnouncement"], "")

            # Empty search results -> dismissible warning notice mentioning REVIEW_TITLE_TAG
            empty_result = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "searchItemIDs": [],
                    "clickReviewTitles": True,
                },
            )
            self.assertEqual(empty_result["mainWindowFocusCount"], 0)
            self.assertEqual(empty_result["selectedItemsCalls"], [])
            self.assertFalse(empty_result["alertHidden"])
            self.assertEqual(empty_result["alertClass"], "status-alert is-warning")
            self.assertFalse(empty_result["alertDismissHidden"])
            self.assertIn(zsync.REVIEW_TITLE_TAG, empty_result["alertHelper"])
            self.assertIn(zsync.REVIEW_TITLE_TAG, empty_result["alertAnnouncement"])

            # Dismissing returns focus to Revisar títulos button
            dismissed = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "searchItemIDs": [],
                    "clickReviewTitles": True,
                    "clickDismiss": True,
                },
            )
            self.assertEqual(dismissed["focusedButton"], "Review titles")
            self.assertTrue(dismissed["alertDismissHidden"])
            self.assertEqual(dismissed["alertTitle"], "Attention after synchronization")

            # Unavailable main Zotero pane -> dismissible warning notice
            unavailable_pane = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "mainWindowAvailable": False,
                    "searchItemIDs": [501],
                    "clickReviewTitles": True,
                },
            )
            self.assertEqual(unavailable_pane["searchCalls"], [])
            self.assertFalse(unavailable_pane["alertHidden"])
            self.assertEqual(unavailable_pane["alertClass"], "status-alert is-warning")
            self.assertFalse(unavailable_pane["alertDismissHidden"])
            self.assertIn("main Zotero window", unavailable_pane["alertHelper"])

    def test_snapshot_without_title_review_field_defaults_safely_to_zero(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            legacy_snapshot = {
                "schemaVersion": 1,
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 4, "total": 4},
                "counts": {
                    "added": 1,
                    "existing": 3,
                    "errors": 0,
                    "duplicateBlocks": 0,
                    "duplicateGroups": 0,
                    "duplicateReview": 0,
                    "pendingImports": 0,
                    "pending": 0,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": 1797420660000, "snapshot": legacy_snapshot},
            )

        self.assertEqual(rendered["title"], "Last synchronization completed")
        self.assertEqual(rendered["metrics"]["titleReview"], "0")
        self.assertEqual(rendered["metrics"]["driveDeletedTrashed"], "0")
        self.assertEqual(rendered["metrics"]["driveDeleteBlocked"], "0")
        self.assertNotIn("is-warning", rendered["metricClasses"]["titleReview"])
        self.assertNotIn("is-warning", rendered["metricClasses"]["driveDeletedTrashed"])
        self.assertNotIn("is-warning", rendered["metricClasses"]["driveDeleteBlocked"])
        self.assertTrue(rendered["alertHidden"])
        self.assertTrue(rendered["reviewTitlesHidden"])
        self.assertFalse(rendered["reviewTitlesHighlighted"])

    def test_publish_sync_status_writes_drive_trash_and_safety_cap_counts(self):
        snapshot = zsync.build_sync_status_snapshot(
            {
                "added": 0,
                "skipped": 12,
                "errors": 0,
                "pending": 1,
                "drive_deleted_trashed_zotero": 3,
                "drive_deleted_blocked_safety_cap": 22,
            },
            "completed",
            "Sincronização finalizada",
        )
        self.assertEqual(snapshot["schemaVersion"], 1)
        self.assertEqual(snapshot["counts"]["driveDeletedTrashed"], 3)
        self.assertEqual(snapshot["counts"]["driveDeleteBlocked"], 22)

    def test_completed_sync_with_drive_trash_only_shows_count_and_recovery_hint(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "schemaVersion": 1,
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-22T15:00:00Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {
                    "added": 0,
                    "existing": 10,
                    "errors": 0,
                    "pending": 0,
                    "pendingImports": 0,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                    "titleReview": 0,
                    "driveDeletedTrashed": 2,
                    "driveDeleteBlocked": 0,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": 1797951660000, "snapshot": snapshot},
            )

        self.assertEqual(rendered["title"], "Last synchronization completed")
        self.assertEqual(rendered["metrics"]["driveDeletedTrashed"], "2")
        self.assertEqual(rendered["metrics"]["driveDeleteBlocked"], "0")
        self.assertNotIn("is-warning", rendered["metricClasses"]["driveDeletedTrashed"])
        self.assertFalse(rendered["alertHidden"])
        self.assertEqual(rendered["alertTitle"], "Items moved to Zotero Trash")
        self.assertIn("2 items deleted on Drive were moved to Zotero Trash", rendered["alertHelper"])
        self.assertIn("recoverable", rendered["alertHelper"])
        self.assertFalse(rendered["openLogHighlighted"])

    def test_completed_sync_with_safety_cap_block_shows_warning_guidance_and_highlights_log(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "schemaVersion": 1,
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-22T15:00:00Z",
                "progress": {"processed": 50, "total": 50},
                "counts": {
                    "added": 0,
                    "existing": 50,
                    "errors": 0,
                    "pending": 1,
                    "pendingImports": 0,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                    "titleReview": 0,
                    "driveDeletedTrashed": 0,
                    "driveDeleteBlocked": 24,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": 1797951660000, "snapshot": snapshot},
            )

        self.assertEqual(rendered["title"], "Synchronization completed with warnings")
        self.assertEqual(rendered["metrics"]["driveDeleteBlocked"], "24")
        self.assertIn("is-warning", rendered["metricClasses"]["driveDeleteBlocked"])
        self.assertFalse(rendered["alertHidden"])
        self.assertEqual(rendered["alertTitle"], "Attention after synchronization")
        self.assertIn("24 Drive deletions were blocked by the safety cap", rendered["alertHelper"])
        self.assertIn("--confirm-bulk-drive-delete", rendered["alertHelper"])
        self.assertTrue(rendered["openLogHighlighted"])

    def test_publish_sync_status_emits_no_ocr_and_shortcut_counts(self):
        cases = [
            ("none", {}, 0, 0),
            ("no_ocr_only", {"no_ocr_pdfs": 3}, 3, 0),
            ("with_shortcuts", {"no_ocr_pdfs": 4, "no_ocr_shortcuts_total": 4}, 4, 4),
            ("none_values", {"no_ocr_pdfs": None, "no_ocr_shortcuts_total": None}, 0, 0),
        ]
        for label, stats, expected_no_ocr, expected_shortcuts in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as temp_dir:
                    status_file = Path(temp_dir) / "sync_status.json"
                    with patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)):
                        zsync.publish_sync_status(stats, "completed", "Sincronização finalizada")
                    snapshot = json.loads(status_file.read_text(encoding="utf-8"))
                self.assertEqual(snapshot["schemaVersion"], 1)
                self.assertEqual(snapshot["counts"]["noOcr"], expected_no_ocr)
                self.assertEqual(snapshot["counts"]["noOcrShortcuts"], expected_shortcuts)

    def test_completed_sync_with_no_ocr_only_shows_warning_guidance_and_button(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            now_ms = 1797420660000
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 5, "total": 5},
                "counts": {
                    "added": 2,
                    "existing": 3,
                    "errors": 0,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                    "titleReview": 0,
                    "noOcr": 2,
                    "noOcrShortcuts": 2,
                    "pendingImports": 0,
                    "pending": 0,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": now_ms, "snapshot": snapshot},
            )

        self.assertEqual(rendered["title"], "Synchronization completed with warnings")
        self.assertEqual(rendered["metrics"]["noOcr"], "2")
        self.assertIn("is-warning", rendered["metricClasses"]["noOcr"])
        self.assertFalse(rendered["alertHidden"])
        self.assertEqual(rendered["alertClass"], "status-alert is-warning")
        self.assertEqual(rendered["alertTitle"], "Attention after synchronization")
        self.assertIn("2 PDFs without searchable text (no OCR)", rendered["alertHelper"])
        self.assertIn("Review no-OCR", rendered["alertHelper"])
        self.assertIn("2 shortcuts available in Drive's 'OCR' folder", rendered["alertHelper"])
        self.assertTrue(rendered["reviewDuplicatesHidden"])
        self.assertTrue(rendered["reviewTitlesHidden"])
        self.assertFalse(rendered["reviewNoOcrHidden"])
        self.assertEqual(rendered["reviewNoOcrLabel"], "Review no-OCR")
        self.assertTrue(rendered["reviewNoOcrHighlighted"])
        self.assertEqual(rendered["reviewNoOcrDataHighlighted"], "true")
        self.assertFalse(rendered["openLogHighlighted"])

        # Without shortcuts, omit Drive OCR folder text
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            no_shortcuts_snapshot = {
                **snapshot,
                "counts": {**snapshot["counts"], "noOcr": 1, "noOcrShortcuts": 0},
            }
            rendered_single = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": now_ms, "snapshot": no_shortcuts_snapshot},
            )
        self.assertIn("1 PDF without searchable text (no OCR)", rendered_single["alertHelper"])
        self.assertNotIn("Drive's 'OCR'", rendered_single["alertHelper"])

    def test_no_ocr_button_highlight_priority_yields_to_urgent_duplicates_and_titles(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            now_ms = 1797420660000
            base_snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 8, "total": 8},
            }

            # Title review takes precedence over no-OCR
            with_titles = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {**base_snapshot, "counts": {"titleReview": 1, "noOcr": 3}},
                },
            )
            self.assertFalse(with_titles["reviewTitlesHidden"])
            self.assertFalse(with_titles["reviewNoOcrHidden"])
            self.assertTrue(with_titles["reviewTitlesHighlighted"])
            self.assertFalse(with_titles["reviewNoOcrHighlighted"])
            self.assertFalse(with_titles["openLogHighlighted"])

            # Duplicate review takes precedence over both title review and no-OCR
            with_duplicates = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {**base_snapshot, "counts": {"duplicateReview": 1, "titleReview": 1, "noOcr": 2}},
                },
            )
            self.assertTrue(with_duplicates["reviewDuplicatesHighlighted"])
            self.assertFalse(with_duplicates["reviewTitlesHighlighted"])
            self.assertFalse(with_duplicates["reviewNoOcrHighlighted"])
            self.assertFalse(with_duplicates["openLogHighlighted"])

            # Urgent error takes precedence over all review buttons
            urgent = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {
                        **base_snapshot,
                        "state": "failed",
                        "lastError": "Falha no WebDAV",
                        "counts": {"noOcr": 2},
                    },
                },
            )
            self.assertFalse(urgent["reviewNoOcrHidden"])
            self.assertFalse(urgent["reviewNoOcrHighlighted"])
            self.assertTrue(urgent["openLogHighlighted"])

            # No-OCR review takes precedence over log-directed completed warning (e.g. pending)
            with_pending = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "nowMs": now_ms,
                    "snapshot": {**base_snapshot, "counts": {"noOcr": 2, "pending": 1}},
                },
            )
            self.assertTrue(with_pending["reviewNoOcrHighlighted"])
            self.assertFalse(with_pending["openLogHighlighted"])

    def test_review_no_ocr_click_searches_tag_selects_items_and_handles_empty_or_unavailable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 10, "total": 10},
                "counts": {"noOcr": 2},
            }

            rendered = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "userLibraryID": 42,
                    "searchItemIDs": [701, 802],
                    "clickReviewNoOcr": True,
                },
            )
            self.assertEqual(
                rendered["searchCalls"],
                [
                    {
                        "libraryID": 42,
                        "conditions": [
                            {
                                "field": "tag",
                                "operator": "is",
                                "value": zsync.NO_OCR_TAG,
                            }
                        ],
                    }
                ],
            )
            self.assertEqual(rendered["mainWindowFocusCount"], 1)
            self.assertEqual(rendered["selectedItemsCalls"], [[701, 802]])
            self.assertTrue(rendered["alertDismissHidden"])
            self.assertIn("2 items selected in Zotero for no-OCR PDF review.", rendered["politeAnnouncement"])
            self.assertEqual(rendered["alertAnnouncement"], "")

            empty_result = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "searchItemIDs": [],
                    "clickReviewNoOcr": True,
                },
            )
            self.assertEqual(empty_result["mainWindowFocusCount"], 0)
            self.assertEqual(empty_result["selectedItemsCalls"], [])
            self.assertFalse(empty_result["alertHidden"])
            self.assertEqual(empty_result["alertClass"], "status-alert is-warning")
            self.assertFalse(empty_result["alertDismissHidden"])
            self.assertIn(zsync.NO_OCR_TAG, empty_result["alertHelper"])
            self.assertIn(zsync.NO_OCR_TAG, empty_result["alertAnnouncement"])

            dismissed = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "searchItemIDs": [],
                    "clickReviewNoOcr": True,
                    "clickDismiss": True,
                },
            )
            self.assertEqual(dismissed["focusedButton"], "Review no-OCR")
            self.assertTrue(dismissed["alertDismissHidden"])
            self.assertEqual(dismissed["alertTitle"], "Attention after synchronization")

            unavailable_pane = self._run_status_harness(
                home,
                {
                    "mode": "render",
                    "snapshot": snapshot,
                    "mainWindowAvailable": False,
                    "searchItemIDs": [701],
                    "clickReviewNoOcr": True,
                },
            )
            self.assertEqual(unavailable_pane["searchCalls"], [])
            self.assertFalse(unavailable_pane["alertHidden"])
            self.assertEqual(unavailable_pane["alertClass"], "status-alert is-warning")
            self.assertFalse(unavailable_pane["alertDismissHidden"])
            self.assertIn("main Zotero window", unavailable_pane["alertHelper"])

    def test_snapshot_without_no_ocr_fields_defaults_safely_to_zero(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            legacy_snapshot = {
                "schemaVersion": 1,
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 4, "total": 4},
                "counts": {
                    "added": 1,
                    "existing": 3,
                    "errors": 0,
                    "duplicateBlocks": 0,
                    "duplicateGroups": 0,
                    "duplicateReview": 0,
                    "titleReview": 0,
                    "pendingImports": 0,
                    "pending": 0,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": 1797420660000, "snapshot": legacy_snapshot},
            )

        self.assertEqual(rendered["title"], "Last synchronization completed")
        self.assertEqual(rendered["metrics"]["noOcr"], "0")
        self.assertNotIn("is-warning", rendered["metricClasses"]["noOcr"])
        self.assertTrue(rendered["alertHidden"])
        self.assertTrue(rendered["reviewNoOcrHidden"])
        self.assertFalse(rendered["reviewNoOcrHighlighted"])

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

    def test_healthy_sync_hides_zero_valued_conditional_and_exception_metrics(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            snapshot = {
                "state": "completed",
                "stage": "Sincronização finalizada",
                "updatedAt": "2026-12-16T11:30:00Z",
                "completedAt": "2026-12-16T11:30:00Z",
                "progress": {"processed": 25, "total": 25},
                "counts": {
                    "added": 4,
                    "existing": 21,
                    "driveDeletedTrashed": 0,
                    "pending": 0,
                    "pendingImports": 0,
                    "errors": 0,
                    "driveDeleteBlocked": 0,
                    "duplicateBlocks": 0,
                    "duplicateReview": 0,
                    "duplicateGroups": 0,
                    "titleReview": 0,
                    "noOcr": 0,
                },
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "nowMs": 1797420660000, "snapshot": snapshot},
            )

        self.assertFalse(rendered["summaryHidden"])
        self.assertTrue(rendered["secondaryRowHidden"])
        self.assertFalse(rendered["metricHidden"]["added"])
        self.assertFalse(rendered["metricHidden"]["existing"])
        for zero_key in (
            "driveDeletedTrashed",
            "pending",
            "pendingImports",
            "errors",
            "driveDeleteBlocked",
            "duplicateBlocks",
            "duplicateReview",
            "duplicateGroups",
            "titleReview",
            "noOcr",
        ):
            self.assertTrue(rendered["metricHidden"][zero_key], f"{zero_key} should be hidden when 0")
        self.assertIn("Added", rendered["summaryText"])
        self.assertIn("Existing", rendered["summaryText"])
        for hidden_label in (
            "Moved to trash",
            "Pending",
            "Queue",
            "Errors",
            "Blocked deletes",
            "Duplicate blocks",
            "Reviews",
            "Duplicate groups",
            "Title reviews",
            "No OCR",
        ):
            self.assertNotIn(hidden_label, rendered["summaryText"])

    def test_metric_visibility_transitions_and_locale_switch_preserve_hidden_state(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to test bootstrap.js status window")
        script = textwrap.dedent(
            """
            const assert = require("assert");
            const fs = require("fs");
            const vm = require("vm");

            const bootstrapPath = process.argv[1];
            const homeDir = process.argv[2];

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
                    get firstChild() { return this.children[0] || null; },
                    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
                    remove() {
                        if (this.parentNode) {
                            this.parentNode.children = this.parentNode.children.filter(c => c !== this);
                            this.parentNode = null;
                        }
                    },
                    setAttribute(n, v) { attrs.set(n, String(v)); },
                    getAttribute(n) { return attrs.has(n) ? attrs.get(n) : null; },
                    hasAttribute(n) { return attrs.has(n); },
                    removeAttribute(n) { attrs.delete(n); },
                    classList: {
                        toggle(cls, force) {
                            const parts = new Set(String(el.className || "").split(/\\s+/).filter(Boolean));
                            const shouldAdd = force === undefined ? !parts.has(cls) : Boolean(force);
                            if (shouldAdd) parts.add(cls); else parts.delete(cls);
                            el.className = Array.from(parts).join(" ");
                            return shouldAdd;
                        },
                        contains(cls) { return String(el.className || "").split(/\\s+/).includes(cls); },
                    },
                    addEventListener(type, fn) {
                        if (!listeners.has(type)) listeners.set(type, []);
                        listeners.get(type).push(fn);
                    },
                    click() {
                        for (const fn of listeners.get("click") || []) fn();
                    },
                };
                return el;
            }

            const head = makeElement("head");
            const body = makeElement("body");
            const doc = {
                documentElement: makeElement("html"),
                title: "",
                head,
                body,
                createElement: makeElement,
                getElementById() { return null; },
            };
            const win = {
                document: doc,
                setInterval() { return 1; },
                clearInterval() {},
                close() {},
            };
            let storedLocale = "en";
            const sandbox = {
                console, Map, Set, Date, Number, Error, JSON, String, Array, Boolean, Math,
                Ci: { nsIFile: "nsIFile" },
                Services: { dirsvc: { get: () => ({ path: homeDir }) } },
                Zotero: {
                    debug() {},
                    logError() {},
                    getMainWindows() { return []; },
                    Prefs: {
                        get() { return storedLocale; },
                        set(_k, v) { storedLocale = v; },
                    },
                    File: {
                        async getContentsAsync() { throw Object.assign(new Error("missing"), { name: "NotFoundError" }); },
                    },
                },
            };

            vm.createContext(sandbox);
            vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });

            const statusState = { window: win, timer: null, refreshing: false };
            sandbox.buildStatusWindow(statusState);

            const nowMs = 1797420660000;
            const makeSnap = (counts) => ({
                state: "completed",
                stage: "Done",
                updatedAt: "2026-12-16T11:30:00Z",
                completedAt: "2026-12-16T11:30:00Z",
                progress: { processed: 10, total: 10 },
                counts: Object.assign({ added: 2, existing: 8 }, counts),
            });

            // 1. Clean sync hides conditional + exception metrics and rowSecondary.
            sandbox.renderStatusWindow(statusState, makeSnap({}), nowMs);
            assert.strictEqual(statusState.metrics.added.parentNode.hidden, false);
            assert.strictEqual(statusState.metrics.existing.parentNode.hidden, false);
            assert.strictEqual(statusState.summaryRowSecondary.hidden, true);

            // 2. Each conditional primary counter reveals immediately when > 0 and re-hides when 0.
            for (const key of ["driveDeletedTrashed", "pending", "pendingImports"]) {
                sandbox.renderStatusWindow(statusState, makeSnap({ [key]: 3 }), nowMs);
                assert.strictEqual(statusState.metrics[key].parentNode.hidden, false, `${key} should be visible when > 0`);
                assert.strictEqual(statusState.summaryRowSecondary.hidden, true, `${key} must not reveal rowSecondary`);
                sandbox.renderStatusWindow(statusState, makeSnap({}), nowMs);
                assert.strictEqual(statusState.metrics[key].parentNode.hidden, true, `${key} should re-hide when 0`);
            }

            // 3. Each exception counter reveals itself with expected tone + rowSecondary, then collapses when back to 0.
            const exceptionTones = {
                errors: "is-error",
                driveDeleteBlocked: "is-warning",
                duplicateBlocks: "is-warning",
                duplicateReview: "is-warning",
                duplicateGroups: "is-warning",
                titleReview: "is-warning",
                noOcr: "is-warning",
            };
            for (const [key, toneClass] of Object.entries(exceptionTones)) {
                sandbox.renderStatusWindow(statusState, makeSnap({ [key]: 1 }), nowMs);
                assert.strictEqual(statusState.metrics[key].parentNode.hidden, false, `${key} should be visible when > 0`);
                assert.strictEqual(statusState.metrics[key].parentNode.classList.contains(toneClass), true, `${key} missing ${toneClass}`);
                assert.strictEqual(statusState.summaryRowSecondary.hidden, false, `${key} should reveal rowSecondary`);
                sandbox.renderStatusWindow(statusState, makeSnap({}), nowMs);
                assert.strictEqual(statusState.metrics[key].parentNode.hidden, true, `${key} should re-hide when 0`);
                assert.strictEqual(statusState.summaryRowSecondary.hidden, true, `rowSecondary should collapse when ${key} returns to 0`);
            }

            // 4. Locale switch updates visible labels while preserving hidden states.
            sandbox.renderStatusWindow(statusState, makeSnap({ pending: 2 }), nowMs);
            assert.strictEqual(statusState.metrics.added.parentNode.firstChild.textContent, "Added: ");
            assert.strictEqual(statusState.metrics.existing.parentNode.firstChild.textContent, "Existing: ");
            assert.strictEqual(statusState.metrics.pending.parentNode.firstChild.textContent, "Pending: ");
            assert.strictEqual(statusState.metrics.pending.parentNode.hidden, false);
            assert.strictEqual(statusState.metrics.errors.parentNode.hidden, true);
            assert.strictEqual(statusState.summaryRowSecondary.hidden, true);

            statusState.langToggleButton.click();
            assert.strictEqual(statusState.metrics.added.parentNode.firstChild.textContent, "Adicionados: ");
            assert.strictEqual(statusState.metrics.existing.parentNode.firstChild.textContent, "Existentes: ");
            assert.strictEqual(statusState.metrics.pending.parentNode.firstChild.textContent, "Pendências: ");
            assert.strictEqual(statusState.metrics.added.parentNode.hidden, false);
            assert.strictEqual(statusState.metrics.existing.parentNode.hidden, false);
            assert.strictEqual(statusState.metrics.pending.parentNode.hidden, false);
            assert.strictEqual(statusState.metrics.driveDeletedTrashed.parentNode.hidden, true);
            assert.strictEqual(statusState.metrics.errors.parentNode.hidden, true);
            assert.strictEqual(statusState.summaryRowSecondary.hidden, true);

            statusState.langToggleButton.click();
            assert.strictEqual(statusState.metrics.added.parentNode.firstChild.textContent, "Added: ");
            assert.strictEqual(statusState.metrics.errors.parentNode.hidden, true);
            assert.strictEqual(statusState.summaryRowSecondary.hidden, true);
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            proc = subprocess.run(
                [node, "-e", script, str(PLUGIN_BOOTSTRAP_PATH), temp_dir],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Metric transition/locale test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

    def test_rendered_status_window_clean_sync_stays_single_row_and_start_aligned_at_560x430(self):
        browser = _find_chromium_binary()
        if not browser:
            self.skipTest("Chrome/Chromium is required to verify rendered 560x430 metric layout")

        bootstrap_src = PLUGIN_BOOTSTRAP_PATH.read_text(encoding="utf-8")
        clean_snapshot = {
            "state": "completed",
            "stage": "Sincronização finalizada",
            "updatedAt": "2026-12-16T11:30:00Z",
            "completedAt": "2026-12-16T11:30:00Z",
            "progress": {"processed": 40, "total": 40},
            "counts": {"added": 4, "existing": 36},
        }
        warning_snapshot = {
            "state": "completed",
            "stage": "Sincronização finalizada com avisos",
            "updatedAt": "2026-12-16T11:30:00Z",
            "completedAt": "2026-12-16T11:30:00Z",
            "progress": {"processed": 40, "total": 40},
            "counts": {
                "added": 4,
                "existing": 33,
                "pending": 1,
                "errors": 1,
                "titleReview": 2,
            },
        }

        def build_doc(snapshot):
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
readSyncStatusSnapshot = async () => ({json.dumps(snapshot)});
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
renderStatusWindow(statusState, {json.dumps(snapshot)}, 1797420660000);
window.__layoutMetrics = () => {{
  const main = document.querySelector("main");
  const rows = Array.from(document.querySelectorAll(".status-summary-row"));
  const addedRect = statusState.metrics.added.parentNode.getBoundingClientRect();
  const existingRect = statusState.metrics.existing.parentNode.getBoundingClientRect();
  const secondaryRect = statusState.summaryRowSecondary.getBoundingClientRect();
  const visibleMetrics = Object.entries(statusState.metrics)
    .filter(([, el]) => !el.parentNode.hidden)
    .map(([key]) => key);
  return {{
    mainScrollHeight: main.scrollHeight,
    mainClientHeight: main.clientHeight,
    rowCount: rows.length,
    secondaryHeight: Math.round(secondaryRect.height),
    secondaryHidden: statusState.summaryRowSecondary.hidden,
    addedTop: Math.round(addedRect.top),
    existingTop: Math.round(existingRect.top),
    addedRight: Math.round(addedRect.right),
    existingLeft: Math.round(existingRect.left),
    gapBetweenCore: Math.round(existingRect.left - addedRect.right),
    visibleMetrics,
  }};
}};
</script>
</body>
</html>
"""

        clean_srcdoc = html.escape(build_doc(clean_snapshot), quote=True)
        warning_srcdoc = html.escape(build_doc(warning_snapshot), quote=True)
        wrapper_html = f"""<!doctype html>
<html><body style="margin:0;">
<iframe id="clean" srcdoc="{clean_srcdoc}" style="width:560px;height:430px;border:0;display:block;"></iframe>
<iframe id="warning" srcdoc="{warning_srcdoc}" style="width:560px;height:430px;border:0;display:block;"></iframe>
<script>
window.addEventListener("load", () => {{
  const payload = {{
    clean: document.getElementById("clean").contentWindow.__layoutMetrics(),
    warning: document.getElementById("warning").contentWindow.__layoutMetrics(),
  }};
  document.documentElement.dataset.metrics = JSON.stringify(payload);
}});
</script>
</body></html>
"""

        with tempfile.TemporaryDirectory() as tmp:
            wrapper_path = Path(tmp) / "summary_layout_check.html"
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
        self.assertIsNotNone(match, "Headless browser did not emit layout metrics")
        metrics = json.loads(html.unescape(match.group(1)))

        clean = metrics["clean"]
        self.assertEqual(clean["visibleMetrics"], ["added", "existing"])
        self.assertTrue(clean["secondaryHidden"])
        self.assertEqual(clean["secondaryHeight"], 0)
        self.assertEqual(clean["addedTop"], clean["existingTop"], f"Core metrics wrapped: {clean}")
        self.assertLess(clean["gapBetweenCore"], 60, f"Core metrics drifted apart: {clean}")
        self.assertLessEqual(
            clean["mainScrollHeight"],
            clean["mainClientHeight"],
            f"Clean sync introduced vertical scrollbar at 560x430: {clean}",
        )

        warning = metrics["warning"]
        self.assertEqual(
            warning["visibleMetrics"],
            ["added", "existing", "pending", "errors", "titleReview"],
        )
        self.assertFalse(warning["secondaryHidden"])
        self.assertGreater(warning["secondaryHeight"], 0)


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
                assert.strictEqual(doc.documentElement.lang, "en");

                // 1b. Focusable main scroll region with heading label and visible focus ring (WCAG 2.1.1 / 2.4.3 / 2.4.7).
                assert(statusState.main, "statusState.main must be set");
                assert.strictEqual(statusState.main.tagName, "main");
                assert.strictEqual(statusState.main.getAttribute("tabindex"), "0");
                assert.strictEqual(statusState.title.id, "zotero-sync-status-title");
                assert.strictEqual(
                    statusState.main.getAttribute("aria-labelledby"),
                    statusState.title.id
                );

                const cssText = sandbox.getStatusWindowStyles();
                assert(
                    /\\.status-main:focus-visible\\s*\\{[^}]*outline:\\s*2px solid AccentColor;[^}]*outline-offset:\\s*-2px;/s.test(cssText),
                    "getStatusWindowStyles() must define .status-main:focus-visible with inset AccentColor outline"
                );
                assert(
                    /\\.status-btn:disabled,\\s*\\.status-btn\\[aria-disabled="true"\\]\\s*\\{[^}]*opacity:\\s*0\\.65;[^}]*cursor:\\s*progress;/s.test(cssText),
                    "getStatusWindowStyles() must style .status-btn[aria-disabled='true']"
                );
                assert(
                    cssText.includes('.status-btn:hover:not(:disabled):not([aria-disabled="true"])'),
                    "getStatusWindowStyles() must exclude aria-disabled from :hover"
                );
                assert(
                    cssText.includes('.status-btn:active:not(:disabled):not([aria-disabled="true"])'),
                    "getStatusWindowStyles() must exclude aria-disabled from :active"
                );
                assert(
                    /\\.status-btn:focus-visible\\s*\\{[^}]*outline:\\s*2px solid AccentColor;[^}]*outline-offset:\\s*2px;/s.test(cssText),
                    "getStatusWindowStyles() must define .status-btn:focus-visible with separated AccentColor outline"
                );
                assert(
                    /\\.status-btn\\.is-highlighted:hover:not\\(:disabled\\):not\\(\\[aria-disabled="true"\\]\\)\\s*\\{[^}]*background-color:\\s*color-mix\\(in srgb, AccentColor 88%, CanvasText 12%\\);[^}]*border-color:\\s*color-mix\\(in srgb, AccentColor 88%, CanvasText 12%\\);/s.test(cssText),
                    "getStatusWindowStyles() must define .status-btn.is-highlighted:hover with AccentColor/CanvasText mix"
                );
                assert(
                    /\\.status-btn\\.is-highlighted:active:not\\(:disabled\\):not\\(\\[aria-disabled="true"\\]\\)\\s*\\{[^}]*background-color:\\s*color-mix\\(in srgb, AccentColor 78%, CanvasText 22%\\);[^}]*border-color:\\s*color-mix\\(in srgb, AccentColor 78%, CanvasText 22%\\);/s.test(cssText),
                    "getStatusWindowStyles() must define .status-btn.is-highlighted:active with AccentColor/CanvasText mix"
                );
                assert(
                    /@media \\(forced-colors: active\\)\\s*\\{[\\s\\S]*\\.status-btn:focus-visible\\s*\\{[^}]*outline:\\s*2px solid Highlight;[^}]*outline-offset:\\s*2px;/s.test(cssText),
                    "getStatusWindowStyles() must define forced-colors .status-btn:focus-visible with Highlight outline"
                );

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

                // Visible alertBox must not duplicate role="alert"; alertLiveRegion is the sole alert channel.
                assert.strictEqual(statusState.alertBox.getAttribute("role"), null);
                function collectElements(node, acc = []) {
                    acc.push(node);
                    for (const child of node.children || []) {
                        collectElements(child, acc);
                    }
                    return acc;
                }
                const alertRoleNodes = collectElements(bodyEl).filter(
                    (el) => el.getAttribute("role") === "alert"
                );
                assert.strictEqual(alertRoleNodes.length, 1);
                assert.strictEqual(alertRoleNodes[0], statusState.alertLiveRegion);

                // 4. Timestamp element must stay outside both live regions.
                assert.strictEqual(statusState.statusLiveRegion.contains(statusState.updated), false);
                assert.strictEqual(statusState.alertLiveRegion.contains(statusState.updated), false);

                // 5. Initial unavailable state hides progress and announces once in polite region.
                assert.strictEqual(statusState.progress.hidden, true);
                assert.strictEqual(statusState.statusLiveRegion.textWrites.length, 1);
                assert(statusState.statusLiveRegion.textContent.includes("Status unavailable"));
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
                assert(statusState.statusLiveRegion.textContent.includes("Last synchronization completed"));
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
                assert(statusState.alertLiveRegion.textContent.includes("Synchronization interrupted"));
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
                const blockRe = /([^{}]+)\\{([^{}]+)\\}/g;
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

            // Main container must allow shrinking, stay within 100% width, and scroll vertically inside viewport.
            const main = body.children.find((c) => c.tagName === "main");
            assert(main, "main element must exist");
            assert.strictEqual(cssBlocks["*, *::before, *::after"]["box-sizing"], "border-box");
            assert.strictEqual(cssBlocks["html, body"]["overflow"], "hidden");
            assert.strictEqual(cssBlocks[".status-main"]["width"], "100%");
            assert.strictEqual(cssBlocks[".status-main"]["min-width"], "0");
            assert.strictEqual(cssBlocks[".status-main"]["min-height"], "0");
            assert.strictEqual(cssBlocks[".status-main"]["overflow-y"], "auto");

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

            // Footer must stay pinned and wrap controls cleanly within narrow viewports.
            const footer = body.children.find((c) => c.tagName === "footer");
            assert(footer, "footer element must exist");
            assert.strictEqual(cssBlocks[".status-footer"]["flex-shrink"], "0");
            assert.strictEqual(cssBlocks[".status-footer"]["display"], "flex");
            assert.strictEqual(cssBlocks[".status-footer"]["flex-wrap"], "wrap");
            assert.strictEqual(cssBlocks[".status-footer"]["min-width"], "0");

            const closeButton = statusState.closeButton;
            assert(closeButton, "Fechar button must exist");
            assert.strictEqual(closeButton.textContent, "Close");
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
            self.assertEqual(sorted(archive.namelist()), ["bootstrap.js", "locales/en.json", "locales/pt-BR.json", "manifest.json"])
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

    def test_rendered_status_window_pins_footer_across_viewports(self):
        browser = _find_chromium_binary()
        if not browser:
            self.skipTest("Chrome/Chromium is required to verify pinned footer layout")

        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_src = (repo_root / "zotero_sync_recognizer" / "bootstrap.js").read_text(encoding="utf-8")

        failed_snapshot = {
            "state": "failed",
            "stage": "Processando PDFs",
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
            "lastError": (
                "Falha ao importar pending.pdf — tempo limite excedido ao gravar anexo no servidor "
                "WebDAV após três tentativas consecutivas em /mnt/webdav/Zotero/Psicologia_Clinica/"
                "Avaliacao_Neuropsicologica_2026_Revisao_Completa_Final_v2.pdf"
            ),
            "updatedAt": "2026-12-16T11:30:00Z",
        }

        inner_doc = f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>Status</title></head>
<body>
<script>
window.Zotero = {{
  debug() {{}},
  logError() {{}},
  getMainWindows() {{ return []; }},
  Server: {{ Endpoints: {{}} }},
  File: {{ getContentsAsync: async () => {json.dumps(json.dumps(failed_snapshot))} }},
}};
window.IOUtils = {{ readUTF8: async () => {json.dumps(json.dumps(failed_snapshot))} }};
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
renderStatusWindow(statusState, {json.dumps(failed_snapshot)}, 1797420660000);
window.__layoutMetrics = () => {{
  const main = document.querySelector(".status-main");
  const footer = document.querySelector(".status-footer");
  const footerRect = footer.getBoundingClientRect();
  const buttons = Array.from(footer.querySelectorAll("button:not([hidden])")).map((b) => {{
    const r = b.getBoundingClientRect();
    return {{
      text: b.textContent,
      left: Math.round(r.left),
      right: Math.round(r.right),
      top: Math.round(r.top),
      bottom: Math.round(r.bottom),
      width: Math.round(r.width),
      height: Math.round(r.height),
      highlighted: b.classList.contains("is-highlighted"),
      dataHighlighted: b.getAttribute("data-highlighted"),
    }};
  }});
  return {{
    viewportWidth: window.innerWidth,
    viewportHeight: window.innerHeight,
    docScrollWidth: document.documentElement.scrollWidth,
    docClientWidth: document.documentElement.clientWidth,
    docScrollHeight: document.documentElement.scrollHeight,
    docClientHeight: document.documentElement.clientHeight,
    mainOverflowY: getComputedStyle(main).overflowY,
    mainScrollHeight: main.scrollHeight,
    mainClientHeight: main.clientHeight,
    footerBottom: Math.round(footerRect.bottom),
    footerTop: Math.round(footerRect.top),
    alertRoleCount: document.querySelectorAll('[role="alert"]').length,
    buttons,
  }};
}};
</script>
</body>
</html>
"""
        escaped_doc = html.escape(inner_doc, quote=True)
        viewports = [("v560x430", 560, 430), ("v320x430", 320, 430), ("v320x380", 320, 380)]
        iframes = "\n".join(
            f'<iframe id="{vid}" srcdoc="{escaped_doc}" style="width:{w}px;height:{h}px;border:0;display:block;"></iframe>'
            for vid, w, h in viewports
        )
        wrapper_html = f"""<!doctype html>
<html><body style="margin:0;">
{iframes}
<script>
window.addEventListener("load", () => {{
  const payload = {{
    v560x430: document.getElementById("v560x430").contentWindow.__layoutMetrics(),
    v320x430: document.getElementById("v320x430").contentWindow.__layoutMetrics(),
    v320x380: document.getElementById("v320x380").contentWindow.__layoutMetrics(),
  }};
  document.documentElement.dataset.metrics = JSON.stringify(payload);
}});
</script>
</body></html>
"""
        with tempfile.TemporaryDirectory() as tmp:
            wrapper_path = Path(tmp) / "pinned_footer_check.html"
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
        self.assertIsNotNone(match, "Headless browser did not emit layout metrics")
        metrics = json.loads(html.unescape(match.group(1)))

        for vid, width, height in viewports:
            item = metrics[vid]
            with self.subTest(viewport=vid):
                self.assertLessEqual(item["docScrollWidth"], item["docClientWidth"], f"{vid}: horizontal overflow ({item})")
                self.assertLessEqual(item["docScrollHeight"], item["docClientHeight"], f"{vid}: document vertical overflow ({item})")
                self.assertEqual(item["mainOverflowY"], "auto", f"{vid}: .status-main must scroll vertically ({item})")
                self.assertLessEqual(item["footerBottom"], height, f"{vid}: footer clipped below viewport ({item})")
                self.assertGreaterEqual(item["footerTop"], 0)
                self.assertEqual(item["alertRoleCount"], 1, f"{vid}: expected single role='alert' ({item})")
                self.assertEqual(len(item["buttons"]), 4)
                for btn in item["buttons"]:
                    self.assertGreater(btn["width"], 0)
                    self.assertGreater(btn["height"], 0)
                    self.assertGreaterEqual(btn["left"], 0)
                    self.assertLessEqual(btn["right"], width, f"{vid}: button {btn['text']} horizontally clipped")
                    self.assertGreaterEqual(btn["top"], 0)
                    self.assertLessEqual(btn["bottom"], height, f"{vid}: button {btn['text']} vertically clipped")
                open_log_btn = next(b for b in item["buttons"] if b["text"] == "Open log")
                self.assertTrue(open_log_btn["highlighted"])
                self.assertEqual(open_log_btn["dataHighlighted"], "true")
                review_btn = next(b for b in item["buttons"] if b["text"] == "Review duplicates")
                self.assertFalse(review_btn["highlighted"])
                self.assertIsNone(review_btn["dataHighlighted"])

    def test_rendered_dismiss_button_meets_target_size_and_returns_focus(self):
        browser = _find_chromium_binary()
        if not browser:
            self.skipTest("Chrome/Chromium is required to verify rendered dismiss button geometry")

        repo_root = Path(__file__).resolve().parent.parent
        bootstrap_src = (repo_root / "zotero_sync_recognizer" / "bootstrap.js").read_text(encoding="utf-8")

        completed_snapshot = {
            "state": "completed",
            "stage": "Sincronização finalizada",
            "progress": {"processed": 10, "total": 10},
            "counts": {"added": 1, "existing": 9},
            "updatedAt": "2026-12-16T11:30:00Z",
        }

        inner_doc = f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>Status</title></head>
<body>
<script>
window.Zotero = {{
  debug() {{}},
  logError() {{}},
  getMainWindows() {{ return []; }},
  Server: {{ Endpoints: {{}} }},
  File: {{
    pathToFile: (p) => ({{ exists: () => String(p || "").endsWith("sync_status.json") }}),
    getContentsAsync: async () => {json.dumps(json.dumps(completed_snapshot))},
  }},
}};
window.IOUtils = {{ readUTF8: async () => {json.dumps(json.dumps(completed_snapshot))} }};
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
renderStatusWindow(statusState, {json.dumps(completed_snapshot)}, 1797420660000);
statusState.openLogButton.click();

window.__dismissMetrics = () => {{
  const dismissBtn = statusState.alertDismissButton;
  const rect = dismissBtn.getBoundingClientRect();
  const before = {{
    hidden: dismissBtn.hidden,
    ariaLabel: dismissBtn.getAttribute("aria-label"),
    width: rect.width,
    height: rect.height,
    docScrollWidth: document.documentElement.scrollWidth,
    docClientWidth: document.documentElement.clientWidth,
  }};
  dismissBtn.focus();
  dismissBtn.click();
  const after = {{
    alertHidden: statusState.alertBox.hidden,
    dismissHidden: dismissBtn.hidden,
    activeElementIsOpenLog: document.activeElement === statusState.openLogButton,
  }};
  return {{ before, after }};
}};
</script>
</body>
</html>
"""
        escaped_doc = html.escape(inner_doc, quote=True)
        wrapper_html = f"""<!doctype html>
<html><body style="margin:0;">
<iframe id="v560" srcdoc="{escaped_doc}" style="width:560px;height:430px;border:0;display:block;"></iframe>
<iframe id="v320" srcdoc="{escaped_doc}" style="width:320px;height:380px;border:0;display:block;"></iframe>
<script>
window.addEventListener("load", () => {{
  const payload = {{
    v560: document.getElementById("v560").contentWindow.__dismissMetrics(),
    v320: document.getElementById("v320").contentWindow.__dismissMetrics(),
  }};
  document.documentElement.dataset.metrics = JSON.stringify(payload);
}});
</script>
</body></html>
"""
        with tempfile.TemporaryDirectory() as tmp:
            wrapper_path = Path(tmp) / "dismiss_check.html"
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
        self.assertIsNotNone(match, "Headless browser did not emit dismiss button metrics")
        metrics = json.loads(html.unescape(match.group(1)))

        for vid in ("v560", "v320"):
            item = metrics[vid]
            with self.subTest(viewport=vid):
                self.assertFalse(item["before"]["hidden"])
                self.assertEqual(item["before"]["ariaLabel"], "Dismiss notice")
                self.assertGreaterEqual(item["before"]["width"], 24, f"{vid}: dismiss button width < 24px ({item})")
                self.assertGreaterEqual(item["before"]["height"], 24, f"{vid}: dismiss button height < 24px ({item})")
                self.assertLessEqual(
                    item["before"]["docScrollWidth"],
                    item["before"]["docClientWidth"],
                    f"{vid}: horizontal overflow with dismissible alert ({item})",
                )
                self.assertTrue(item["after"]["alertHidden"])
                self.assertTrue(item["after"]["dismissHidden"])
                self.assertTrue(item["after"]["activeElementIsOpenLog"])


class StatusWindowPollingOptimizationTests(unittest.TestCase):
    """Verify sync I/O removal, parse/DOM deduplication, idle backoff, and visibility pause."""

    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js harness")
    def test_snapshot_read_avoids_sync_exists_and_deduplicates_json_parse_with_error_recovery(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            status_file = home / ".cache" / "zotero_sync_webdav" / "sync_status.json"

            script = textwrap.dedent(
                r"""
                const assert = require("assert");
                const fs = require("fs");
                const vm = require("vm");

                const bootstrapPath = process.argv[1];
                const homeDir = process.argv[2];
                const statusPath = process.argv[3];

                let pathToFileCalls = 0;
                let existsCalls = 0;
                let jsonParseCalls = 0;
                const CountingJSON = {
                    stringify: JSON.stringify.bind(JSON),
                    parse(...args) {
                        jsonParseCalls += 1;
                        return JSON.parse(...args);
                    },
                };

                const sandbox = {
                    console, Map, Set, Date, Number, Error, String, Array, Boolean, Math,
                    JSON: CountingJSON,
                    Ci: { nsIFile: "nsIFile" },
                    Services: { dirsvc: { get: () => ({ path: homeDir }) } },
                    Zotero: {
                        debug() {},
                        logError() {},
                        File: {
                            pathToFile(p) {
                                pathToFileCalls += 1;
                                return {
                                    path: p,
                                    exists() {
                                        existsCalls += 1;
                                        return fs.existsSync(p);
                                    },
                                };
                            },
                            async getContentsAsync(p) {
                                return fs.readFileSync(p, "utf8");
                            },
                        },
                    },
                };
                vm.createContext(sandbox);
                vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });

                (async () => {
                    const cache = { raw: null, snapshot: null };

                    // Missing file must classify asynchronously without pathToFile / exists().
                    const missing = await sandbox.readSyncStatusSnapshot(cache);
                    assert.strictEqual(missing.state, "unavailable");
                    assert.strictEqual(missing.reason, "missing");
                    assert.strictEqual(pathToFileCalls, 0);
                    assert.strictEqual(existsCalls, 0);
                    assert.strictEqual(jsonParseCalls, 0);
                    assert.strictEqual(cache.raw, null);
                    assert.strictEqual(cache.snapshot, null);

                    // Zero-arg signature remains supported and still avoids exists().
                    const missingZeroArg = await sandbox.readSyncStatusSnapshot();
                    assert.strictEqual(missingZeroArg.state, "unavailable");
                    assert.strictEqual(missingZeroArg.reason, "missing");
                    assert.strictEqual(existsCalls, 0);

                    // Create valid snapshot -> parses once, second identical read skips JSON.parse.
                    fs.mkdirSync(require("path").dirname(statusPath), { recursive: true });
                    const payload = JSON.stringify({
                        state: "completed",
                        stage: "Sincronização finalizada",
                        updatedAt: "2026-12-16T11:30:00Z",
                    });
                    fs.writeFileSync(statusPath, payload);

                    const snap1 = await sandbox.readSyncStatusSnapshot(cache);
                    assert.strictEqual(snap1.state, "completed");
                    assert.strictEqual(jsonParseCalls, 1);
                    assert.strictEqual(existsCalls, 0);

                    const snap2 = await sandbox.readSyncStatusSnapshot(cache);
                    assert.strictEqual(snap2, snap1);
                    assert.strictEqual(jsonParseCalls, 1);
                    assert.strictEqual(existsCalls, 0);

                    // Corrupt JSON clears cache so subsequent recovery with identical original payload parses fresh.
                    fs.writeFileSync(statusPath, "{corrupt");
                    const invalid = await sandbox.readSyncStatusSnapshot(cache);
                    assert.strictEqual(invalid.state, "unavailable");
                    assert.strictEqual(invalid.reason, "invalid");
                    assert.strictEqual(cache.raw, null);
                    assert.strictEqual(cache.snapshot, null);
                    const parsesAfterInvalid = jsonParseCalls;

                    fs.writeFileSync(statusPath, payload);
                    const recovered = await sandbox.readSyncStatusSnapshot(cache);
                    assert.strictEqual(recovered.state, "completed");
                    assert.strictEqual(jsonParseCalls, parsesAfterInvalid + 1);
                    assert.strictEqual(existsCalls, 0);

                    // Read error (deleted file) also clears cache so restoring original payload parses fresh.
                    fs.unlinkSync(statusPath);
                    const deleted = await sandbox.readSyncStatusSnapshot(cache);
                    assert.strictEqual(deleted.state, "unavailable");
                    assert.strictEqual(deleted.reason, "missing");
                    assert.strictEqual(cache.raw, null);

                    fs.writeFileSync(statusPath, payload);
                    const recoveredAfterMissing = await sandbox.readSyncStatusSnapshot(cache);
                    assert.strictEqual(recoveredAfterMissing.state, "completed");
                    assert.strictEqual(jsonParseCalls, parsesAfterInvalid + 2);
                    assert.strictEqual(existsCalls, 0);
                })().catch(err => {
                    console.error(err);
                    process.exit(1);
                });
                """
            )
            proc = subprocess.run(
                ["node", "-e", script, str(PLUGIN_BOOTSTRAP_PATH), str(home), str(status_file)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Snapshot cache test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

    @unittest.skipUnless(shutil.which("node"), "node is required to execute bootstrap.js harness")
    def test_idle_backoff_visibility_pause_deduplicated_dom_and_1h_simulation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            status_file = home / ".cache" / "zotero_sync_webdav" / "sync_status.json"
            status_file.parent.mkdir(parents=True)
            status_file.write_text(
                json.dumps({
                    "state": "completed",
                    "stage": "Sincronização finalizada",
                    "updatedAt": "2026-12-16T11:30:00Z",
                    "progress": {"processed": 10, "total": 10},
                    "counts": {"added": 2, "existing": 8},
                }),
                encoding="utf-8",
            )

            script = textwrap.dedent(
                r"""
                const assert = require("assert");
                const fs = require("fs");
                const vm = require("vm");

                const bootstrapPath = process.argv[1];
                const homeDir = process.argv[2];
                const statusPath = process.argv[3];

                let currentNowMs = 1797420660000; // 2026-12-16T11:31:00Z
                let toLocaleStringCalls = 0;
                const RealDate = Date;
                class FakeDate extends RealDate {
                    constructor(...args) {
                        if (args.length === 0) super(currentNowMs);
                        else super(...args);
                    }
                    static now() { return currentNowMs; }
                    toLocaleString(...args) {
                        toLocaleStringCalls += 1;
                        return super.toLocaleString(...args);
                    }
                }

                let jsonParseCalls = 0;
                const CountingJSON = {
                    stringify: JSON.stringify.bind(JSON),
                    parse(...args) {
                        jsonParseCalls += 1;
                        return JSON.parse(...args);
                    },
                };

                let totalStatusTextWrites = 0;
                let existsCalls = 0;
                function makeElement(tagName) {
                    const attrs = new Map();
                    const listeners = new Map();
                    const el = {
                        tagName: String(tagName || "").toUpperCase(),
                        id: "",
                        className: "",
                        _textContent: "",
                        textWrites: [],
                        hidden: false,
                        disabled: false,
                        type: "",
                        max: 0,
                        value: 0,
                        children: [],
                        parentNode: null,
                        style: {},
                        get textContent() { return this._textContent; },
                        set textContent(v) {
                            this._textContent = String(v);
                            this.textWrites.push(this._textContent);
                            totalStatusTextWrites += 1;
                        },
                        get firstChild() { return this.children[0] || null; },
                        appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
                        remove() {
                            if (this.parentNode) {
                                this.parentNode.children = this.parentNode.children.filter(c => c !== this);
                                this.parentNode = null;
                            }
                        },
                        setAttribute(n, v) { attrs.set(n, String(v)); },
                        getAttribute(n) { return attrs.has(n) ? attrs.get(n) : null; },
                        hasAttribute(n) { return attrs.has(n); },
                        removeAttribute(n) { attrs.delete(n); },
                        classList: {
                            toggle(cls, force) {
                                const parts = new Set(String(el.className || "").split(/\s+/).filter(Boolean));
                                const shouldAdd = force === undefined ? !parts.has(cls) : Boolean(force);
                                if (shouldAdd) parts.add(cls); else parts.delete(cls);
                                el.className = Array.from(parts).join(" ");
                                return shouldAdd;
                            },
                            contains(cls) { return String(el.className || "").split(/\s+/).includes(cls); },
                        },
                        addEventListener(type, fn) {
                            if (!listeners.has(type)) listeners.set(type, []);
                            listeners.get(type).push(fn);
                        },
                        click() { for (const fn of listeners.get("click") || []) fn(); },
                    };
                    return el;
                }

                const docListeners = new Map();
                const head = makeElement("head");
                const body = makeElement("body");
                const doc = {
                    documentElement: makeElement("html"),
                    title: "",
                    hidden: false,
                    head,
                    body,
                    createElement: makeElement,
                    getElementById() { return null; },
                    addEventListener(type, fn) {
                        if (!docListeners.has(type)) docListeners.set(type, new Set());
                        docListeners.get(type).add(fn);
                    },
                    removeEventListener(type, fn) {
                        if (docListeners.has(type)) docListeners.get(type).delete(fn);
                    },
                    dispatchVisibilityChange() {
                        for (const fn of docListeners.get("visibilitychange") || []) fn();
                    },
                };

                let nextTimerId = 1;
                let activeTimer = null;
                const scheduledIntervals = [];
                const clearedTimerIds = [];
                const win = {
                    document: doc,
                    setInterval(fn, ms) {
                        const id = nextTimerId++;
                        activeTimer = { id, fn, ms };
                        scheduledIntervals.push(ms);
                        return id;
                    },
                    clearInterval(id) {
                        clearedTimerIds.push(id);
                        if (activeTimer && activeTimer.id === id) {
                            activeTimer = null;
                        }
                    },
                    close() {},
                };

                function makeNsIFile(initialPath) {
                    let currentPath = initialPath;
                    return {
                        get path() { return currentPath; },
                        initWithPath(p) { currentPath = p; },
                        exists() {
                            existsCalls += 1;
                            return fs.existsSync(currentPath);
                        },
                        launch() {},
                        reveal() {},
                    };
                }

                const sandbox = {
                    console, Map, Set, Number, Error, String, Array, Boolean, Math,
                    JSON: CountingJSON,
                    Date: FakeDate,
                    Ci: { nsIFile: "nsIFile" },
                    Cc: { "@mozilla.org/file/local;1": { createInstance: () => makeNsIFile("") } },
                    Services: { dirsvc: { get: () => makeNsIFile(homeDir) } },
                    Zotero: {
                        debug() {},
                        logError() {},
                        File: {
                            pathToFile: (p) => makeNsIFile(p),
                            async getContentsAsync(p) { return fs.readFileSync(p, "utf8"); },
                        },
                    },
                };
                vm.createContext(sandbox);
                vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });

                (async () => {
                    const statusState = { window: win, timer: null, refreshing: false };
                    sandbox.buildStatusWindow(statusState);
                    await new Promise(r => setImmediate(r));

                    // Initial timer must be 2000ms.
                    assert.strictEqual(activeTimer.ms, 2000);
                    assert.strictEqual(existsCalls, 0);
                    assert.strictEqual(jsonParseCalls, 1);
                    assert.strictEqual(toLocaleStringCalls, 1);
                    const writesAfterInitial = totalStatusTextWrites;

                    // Simulated 1-hour idle window (3,600,000 ms) in completed state.
                    let simulatedMs = 0;
                    let pollTicks = 0;
                    while (simulatedMs < 3600000) {
                        const step = activeTimer.ms;
                        simulatedMs += step;
                        currentNowMs += step;
                        pollTicks += 1;
                        await activeTimer.fn();
                    }

                    // After first unchanged idle tick, polling must have backed off to 15,000ms.
                    assert.strictEqual(activeTimer.ms, 15000);
                    assert(clearedTimerIds.length >= 1, "expected clearInterval when backing off");
                    assert.strictEqual(existsCalls, 0, "zero sync exists() calls during 1h idle");
                    assert.strictEqual(jsonParseCalls, 1, "zero repeat JSON.parse calls during 1h idle");
                    assert.strictEqual(toLocaleStringCalls, 1, "zero repeat toLocaleString calls during 1h idle");
                    assert.strictEqual(totalStatusTextWrites, writesAfterInitial, "zero DOM text writes during 1h idle");
                    // 1 tick at 2s + 240 ticks at 15s = 241 ticks (vs 1,800 ticks before).
                    assert(pollTicks <= 245, `expected <= 245 idle polls in 1h, got ${pollTicks}`);

                    // Manual refresh must immediately switch back to 2,000ms.
                    statusState.refreshButton.click();
                    assert.strictEqual(activeTimer.ms, 2000);
                    await new Promise(r => setImmediate(r));
                    assert.strictEqual(activeTimer.ms, 2000);
                    assert.strictEqual(statusState.statusLiveRegion.textContent, "Status refreshed.");

                    // Unchanged idle tick backs off to 15,000ms again.
                    currentNowMs += 2000;
                    await activeTimer.fn();
                    assert.strictEqual(activeTimer.ms, 15000);

                    // Transient notice (missing log) switches immediately back to 2,000ms and persists until dismissed.
                    statusState.openLogButton.click();
                    assert.strictEqual(activeTimer.ms, 2000);
                    assert.strictEqual(statusState.alertBox.hidden, false);

                    currentNowMs += 2000;
                    await activeTimer.fn();
                    assert.strictEqual(activeTimer.ms, 2000);
                    assert.strictEqual(statusState.alertBox.hidden, false);

                    currentNowMs += 7000;
                    await activeTimer.fn();
                    assert.strictEqual(statusState.alertBox.hidden, false);

                    statusState.alertDismissButton.click();
                    assert.strictEqual(statusState.alertBox.hidden, true);

                    // Subsequent unchanged idle tick backs off to 15,000ms.
                    currentNowMs += 2000;
                    await activeTimer.fn();
                    assert.strictEqual(activeTimer.ms, 15000);

                    // Transition to running switches immediately to 2,000ms and preserves 15-min stale detection.
                    const runningStartIso = new RealDate(currentNowMs).toISOString();
                    fs.writeFileSync(statusPath, JSON.stringify({
                        state: "running",
                        stage: "Processando PDFs",
                        updatedAt: runningStartIso,
                        progress: { processed: 5, total: 20 },
                        counts: { added: 1, existing: 4 },
                    }));
                    currentNowMs += 15000;
                    await activeTimer.fn();
                    assert.strictEqual(activeTimer.ms, 2000);
                    assert.strictEqual(statusState.title.textContent, "Synchronization in progress");
                    assert.strictEqual(statusState.alertBox.hidden, true);

                    // Even with identical raw JSON, crossing the 15-min stale threshold triggers a re-render.
                    const parsesBeforeStale = jsonParseCalls;
                    currentNowMs += 16 * 60 * 1000;
                    await activeTimer.fn();
                    assert.strictEqual(jsonParseCalls, parsesBeforeStale, "stale check must reuse cached parsed JSON");
                    assert.strictEqual(activeTimer.ms, 2000, "running state stays at 2000ms");
                    assert.strictEqual(statusState.title.textContent, "Synchronization possibly interrupted");
                    assert.strictEqual(statusState.alertBox.hidden, false);

                    // Hiding document pauses polling; restoring visibility refreshes and resumes polling.
                    doc.hidden = true;
                    doc.dispatchVisibilityChange();
                    assert.strictEqual(activeTimer, null, "polling must pause while document is hidden");

                    fs.writeFileSync(statusPath, JSON.stringify({
                        state: "failed",
                        stage: "Erro fatal",
                        updatedAt: new RealDate(currentNowMs).toISOString(),
                        lastError: "Mount offline",
                    }));
                    doc.hidden = false;
                    doc.dispatchVisibilityChange();
                    await new Promise(r => setImmediate(r));
                    assert(activeTimer !== null && activeTimer.ms === 2000, "polling must resume on visibility restore");
                    assert.strictEqual(statusState.title.textContent, "Synchronization interrupted");

                    // Unchanged failed state backs off to 15,000ms.
                    currentNowMs += 2000;
                    await activeTimer.fn();
                    assert.strictEqual(activeTimer.ms, 15000);

                    // stopStatusPolling clears timer and removes visibilitychange listener.
                    assert.strictEqual(docListeners.get("visibilitychange").size, 1);
                    sandbox.stopStatusPolling(statusState);
                    assert.strictEqual(activeTimer, null);
                    assert.strictEqual(docListeners.get("visibilitychange").size, 0);
                })().catch(err => {
                    console.error(err);
                    process.exit(1);
                });
                """
            )
            proc = subprocess.run(
                ["node", "-e", script, str(PLUGIN_BOOTSTRAP_PATH), str(home), str(status_file)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Polling optimization test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


    def test_highlighted_button_hover_active_and_focus_contrast(self):
        script = textwrap.dedent(
            """
            const fs = require("fs");
            const vm = require("vm");
            const code = fs.readFileSync(process.argv[1], "utf8");
            const sandbox = {
                console,
                Map,
                Date,
                Number,
                Math,
            };
            vm.runInNewContext(code, sandbox, { filename: process.argv[1] });
            process.stdout.write(sandbox.getStatusWindowStyles());
            """
        )
        proc = subprocess.run(
            ["node", "-e", script, str(PLUGIN_BOOTSTRAP_PATH)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        css_text = proc.stdout

        def parse_hex(hex_color):
            hex_color = hex_color.lstrip("#")
            return tuple(int(hex_color[i : i + 2], 16) for i in (0, 2, 4))

        def mix_srgb(color_a, weight_a_pct, color_b, weight_b_pct):
            total = weight_a_pct + weight_b_pct
            wa = weight_a_pct / total
            wb = weight_b_pct / total
            return tuple(a * wa + b * wb for a, b in zip(color_a, color_b))

        def relative_luminance(rgb):
            def linearize(channel):
                s = channel / 255.0
                return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

            r, g, b = (linearize(c) for c in rgb)
            return 0.2126 * r + 0.7152 * g + 0.0722 * b

        def contrast_ratio(rgb1, rgb2):
            l1 = relative_luminance(rgb1)
            l2 = relative_luminance(rgb2)
            lighter, darker = max(l1, l2), min(l1, l2)
            return (lighter + 0.05) / (darker + 0.05)

        hover_match = re.search(
            r'\.status-btn\.is-highlighted:hover:not\(:disabled\):not\(\[aria-disabled="true"\]\)\s*\{[^}]*'
            r"background-color:\s*color-mix\(in srgb,\s*AccentColor\s+(\d+(?:\.\d+)?)%,\s*CanvasText\s+(\d+(?:\.\d+)?)%\);",
            css_text,
            re.S,
        )
        active_match = re.search(
            r'\.status-btn\.is-highlighted:active:not\(:disabled\):not\(\[aria-disabled="true"\]\)\s*\{[^}]*'
            r"background-color:\s*color-mix\(in srgb,\s*AccentColor\s+(\d+(?:\.\d+)?)%,\s*CanvasText\s+(\d+(?:\.\d+)?)%\);",
            css_text,
            re.S,
        )
        footer_match = re.search(
            r"\.status-footer\s*\{[^}]*"
            r"background-color:\s*color-mix\(in srgb,\s*CanvasText\s+(\d+(?:\.\d+)?)%,\s*Canvas\);",
            css_text,
            re.S,
        )
        self.assertIsNotNone(hover_match, "Missing highlighted :hover color-mix rule")
        self.assertIsNotNone(active_match, "Missing highlighted :active color-mix rule")
        self.assertIsNotNone(footer_match, "Missing .status-footer background color-mix rule")

        hover_accent_pct, hover_text_pct = float(hover_match.group(1)), float(hover_match.group(2))
        active_accent_pct, active_text_pct = float(active_match.group(1)), float(active_match.group(2))
        footer_text_pct = float(footer_match.group(1))
        footer_canvas_pct = 100.0 - footer_text_pct

        themes = [
            {
                "name": "Light Firefox Adwaita",
                "Canvas": "#ffffff",
                "CanvasText": "#15141a",
                "AccentColor": "#0060df",
                "AccentColorText": "#ffffff",
            },
            {
                "name": "Light Classic Windows",
                "Canvas": "#ffffff",
                "CanvasText": "#000000",
                "AccentColor": "#0060df",
                "AccentColorText": "#ffffff",
            },
            {
                "name": "Dark Firefox Adwaita",
                "Canvas": "#1c1b22",
                "CanvasText": "#fbfbfe",
                "AccentColor": "#00ddff",
                "AccentColorText": "#15141a",
            },
            {
                "name": "Dark Firefox Blue Accent",
                "Canvas": "#23222b",
                "CanvasText": "#fbfbfe",
                "AccentColor": "#73a7f3",
                "AccentColorText": "#15141a",
            },
        ]

        for theme in themes:
            canvas = parse_hex(theme["Canvas"])
            canvas_text = parse_hex(theme["CanvasText"])
            accent = parse_hex(theme["AccentColor"])
            accent_text = parse_hex(theme["AccentColorText"])

            rest_ratio = contrast_ratio(accent, accent_text)
            hover_bg = mix_srgb(accent, hover_accent_pct, canvas_text, hover_text_pct)
            active_bg = mix_srgb(accent, active_accent_pct, canvas_text, active_text_pct)
            hover_ratio = contrast_ratio(hover_bg, accent_text)
            active_ratio = contrast_ratio(active_bg, accent_text)

            footer_bg = mix_srgb(canvas_text, footer_text_pct, canvas, footer_canvas_pct)
            focus_outline_ratio = contrast_ratio(accent, footer_bg)

            self.assertGreaterEqual(
                rest_ratio,
                4.5,
                f"{theme['name']} rest contrast {rest_ratio:.2f}:1 below 4.5:1",
            )
            self.assertGreaterEqual(
                hover_ratio,
                4.5,
                f"{theme['name']} hover contrast {hover_ratio:.2f}:1 below 4.5:1",
            )
            self.assertGreaterEqual(
                active_ratio,
                4.5,
                f"{theme['name']} active contrast {active_ratio:.2f}:1 below 4.5:1",
            )
            self.assertGreaterEqual(
                focus_outline_ratio,
                3.0,
                f"{theme['name']} focus outline contrast {focus_outline_ratio:.2f}:1 below 3.0:1",
            )


class PhaseScopedStatusProgressTests(unittest.TestCase):
    """Verify phase-scoped status contract, post-scan updates, and UI rendering."""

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

    def test_snapshot_includes_additive_phase_metadata_while_preserving_top_level_progress(self):
        stats = {
            "sync_started_at": "2026-12-22T10:00:00+00:00",
            "processed": 40,
            "folder_total_pdfs": 40,
            "added": 3,
            "skipped": 37,
        }
        indeterminate_snap = zsync.build_sync_status_snapshot(
            stats,
            "running",
            "Limpando duplicatas bibliográficas",
            phase="bibliographic_cleanup",
            phase_progress=zsync.build_phase_progress(
                "indeterminate",
                label="Limpando duplicatas bibliográficas...",
            ),
        )
        self.assertEqual(indeterminate_snap["schemaVersion"], 1)
        self.assertEqual(indeterminate_snap["progress"], {"processed": 40, "total": 40})
        self.assertEqual(indeterminate_snap["phase"], "bibliographic_cleanup")
        self.assertEqual(
            indeterminate_snap["phaseProgress"],
            {
                "mode": "indeterminate",
                "label": "Limpando duplicatas bibliográficas...",
            },
        )

        determinate_snap = zsync.build_sync_status_snapshot(
            stats,
            "running",
            "Baixando anexo 5 de 12",
            phase="materialize_downloads",
            phase_progress=zsync.build_phase_progress(
                "determinate",
                completed=5,
                total=12,
                label="Anexos baixados",
            ),
        )
        self.assertEqual(determinate_snap["progress"], {"processed": 40, "total": 40})
        self.assertEqual(determinate_snap["phase"], "materialize_downloads")
        self.assertEqual(
            determinate_snap["phaseProgress"],
            {
                "mode": "determinate",
                "completed": 5,
                "total": 12,
                "label": "Anexos baixados",
            },
        )

        # Throttling helper emits on 1st, interval multiples, and final item only.
        emitted = [
            i for i in range(1, 13) if zsync.should_publish_progress_update(i, 12, interval=5)
        ]
        self.assertEqual(emitted, [1, 5, 10, 12])

    def test_execute_sync_body_publishes_all_post_scan_phases(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            drive_dir = Path(temp_dir) / "drive"
            storage_dir = Path(temp_dir) / "storage"
            drive_dir.mkdir()
            storage_dir.mkdir()
            pdf_file = drive_dir / "doc1.pdf"
            pdf_file.write_bytes(b"%PDF-1.4\nhello\n%%EOF\n")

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
                published.append(
                    zsync.build_sync_status_snapshot(
                        stats,
                        state,
                        stage,
                        completed_at,
                        phase=phase,
                        phase_progress=phase_progress,
                        stage_key=stage_key,
                        stage_params=stage_params,
                    )
                )

            class _FakeZot:
                pass

            def fake_materialize(*args, **kwargs):
                # Trigger post_pass1_mutated so reconcile_drive_collection_paths runs too.
                args[10]["materialized_drive"] += 1

            from contextlib import ExitStack

            quarantine_dir = Path(temp_dir) / "quarantine"
            quarantine_dir.mkdir()
            patches = [
                patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                patch.object(zsync, "QUARANTINE_DIR", str(quarantine_dir)),
                patch.object(zsync, "HASH_CACHE", {}),
                patch.object(zsync, "ensure_single_instance"),
                patch.object(zsync, "purge_quarantine"),
                patch.object(zsync, "purge_old_logs"),
                patch.object(zsync, "preflight_checks", return_value=[]),
                patch.object(zsync, "publish_sync_status", side_effect=capture_publish),
                patch.object(zsync, "preprocess_drive_duplicate_folders"),
                patch.object(zsync, "check_environment_requirements"),
                patch.object(zsync, "connect_zotero_client", return_value=_FakeZot()),
                patch.object(zsync, "collect_all_attachments", return_value=([], {}, {})),
                patch.object(zsync, "normalize_standalone_attachment_names", return_value=False),
                patch.object(zsync, "recognize_standalone_pdf_attachments", return_value=False),
                patch.object(zsync, "collect_all_bibliographic_items", return_value=[]),
                patch.object(zsync, "enforce_attachment_metadata_filenames", return_value=False),
                patch.object(zsync, "fetch_zotero_collections", return_value=[]),
                patch.object(zsync, "reconcile_collection_folder_renames", return_value=False),
                patch.object(zsync, "ensure_drive_content_collections", return_value=False),
                patch.object(zsync, "ensure_unified_vault_collection_directories"),
                patch.object(zsync, "ensure_desktop_recognizer_available", return_value=False),
                patch.object(zsync, "reconcile_drive_collection_paths"),
                patch.object(zsync, "probe_pdf_content_read", return_value=True),
                patch.object(zsync, "run_safe_bibliographic_duplicate_cleanup", return_value=False),
                patch.object(zsync, "clear_stale_review_duplicate_tags"),
                patch.object(zsync, "materialize_zotero_attachments_to_drive", side_effect=fake_materialize),
                patch.object(zsync, "prune_superseded_collections", return_value=False),
                patch.object(zsync, "web_cache_enabled", return_value=True),
                patch.object(zsync, "reconcile_zotero_web_cache"),
                patch.object(zsync, "write_folder_ledger_if_clean"),
                patch.object(zsync, "apply_run_events_to_stats"),
                patch.object(zsync, "update_pending_import_queue_files"),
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

        phases = [snap.get("phase") for snap in published]
        for expected_phase in (
            "preparing",
            "drive_scan",
            "bibliographic_cleanup",
            "stale_review_tags",
            "materialize_zotero_to_drive",
            "reconcile_collections",
            "prune_collections",
            "web_cache",
            "completed",
        ):
            self.assertIn(expected_phase, phases, f"Missing phase {expected_phase} in {phases}")

        # Verify ordering: drive_scan precedes all post-scan phases in exact pipeline order.
        post_scan_phases = [
            "bibliographic_cleanup",
            "stale_review_tags",
            "materialize_zotero_to_drive",
            "reconcile_collections",
            "prune_collections",
            "web_cache",
        ]
        last_drive_scan_idx = max(i for i, p in enumerate(phases) if p == "drive_scan")
        post_indices = [phases.index(p) for p in post_scan_phases]
        self.assertGreater(post_indices[0], last_drive_scan_idx)
        self.assertEqual(post_indices, sorted(post_indices))

        for phase_name in post_scan_phases:
            snap = next(s for s in published if s.get("phase") == phase_name)
            self.assertEqual(snap["state"], "running")
            self.assertEqual(snap["phaseProgress"]["mode"], "indeterminate")
            self.assertTrue(snap["stage"])

    def test_materialize_parallel_downloads_publishes_throttled_determinate_progress(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            drive_dir = Path(temp_dir) / "drive"
            storage_dir = Path(temp_dir) / "storage"
            status_file = Path(temp_dir) / "sync_status.json"
            drive_dir.mkdir()
            storage_dir.mkdir()

            attachments = []
            for idx in range(12):
                key = f"DLKY{idx:04d}"
                attachments.append(
                    {
                        "key": key,
                        "data": {
                            "key": key,
                            "itemType": "attachment",
                            "filename": f"paper-{idx:02d}.pdf",
                            "contentType": "application/pdf",
                            "dateModified": "2026-12-22T10:00:00Z",
                        },
                    }
                )

            class _FakeWorkerClient:
                def dump(self, key, filename, path):
                    (Path(path) / filename).write_bytes(f"%PDF-1.4 {key}\n%%EOF\n".encode("utf-8"))

            published_snapshots: list[dict] = []
            orig_publish = zsync.publish_sync_status

            def spy_publish(*args, **kwargs):
                orig_publish(*args, **kwargs)
                published_snapshots.append(json.loads(status_file.read_text(encoding="utf-8")))

            stats = {
                "processed": 40,
                "folder_total_pdfs": 40,
                "downloaded_zotero": 0,
                "local_copies": 0,
                "materialized_drive": 0,
                "errors": 0,
                "renamed_local": 0,
                "renamed_webdav": 0,
                "pruned_drive_duplicates": 0,
                "canonical_attachment_names": 0,
            }

            with (
                patch.object(zsync, "TARGET_FOLDER", str(drive_dir)),
                patch.object(zsync, "LOCAL_COPY_DIR", str(storage_dir)),
                patch.object(zsync, "SYNC_STATUS_FILE", str(status_file)),
                patch.object(zsync, "SYNC_STATUS_PROGRESS_INTERVAL", 5),
                patch.object(zsync, "publish_sync_status", side_effect=spy_publish),
            ):
                zsync.materialize_zotero_attachments_to_drive(
                    object(),
                    attachments,
                    {},
                    {},
                    {},
                    {},
                    {},
                    {},
                    lambda: {},
                    {},
                    stats,
                    [],
                    download_workers=3,
                    worker_client_factory=lambda _gate: _FakeWorkerClient(),
                )

            self.assertEqual(stats["downloaded_zotero"], 12)
            # Throttled to 1st, 5th, 10th, and 12th (4 writes, not 12).
            self.assertEqual(len(published_snapshots), 4)
            completed_counts = [s["phaseProgress"]["completed"] for s in published_snapshots]
            self.assertEqual(completed_counts, [1, 5, 10, 12])
            for snap in published_snapshots:
                self.assertEqual(snap["state"], "running")
                self.assertEqual(snap["phase"], "materialize_downloads")
                self.assertEqual(snap["phaseProgress"]["mode"], "determinate")
                self.assertEqual(snap["phaseProgress"]["total"], 12)
                self.assertEqual(snap["phaseProgress"]["label"], "Attachments downloaded")
                self.assertEqual(snap["phaseProgress"]["labelKey"], "progress.attachments_downloaded")
                self.assertEqual(snap["stageKey"], "stage.downloading_attachment_progress")
                self.assertEqual(snap["progress"], {"processed": 40, "total": 40})
                self.assertTrue(snap["updatedAt"])

    def test_status_window_renders_indeterminate_for_all_post_scan_phases(self):
        post_scan_cases = [
            ("bibliographic_cleanup", "Limpando duplicatas bibliográficas", "Limpando duplicatas bibliográficas..."),
            ("stale_review_tags", "Limpando tags de revisão antigas", "Limpando tags de revisão antigas..."),
            ("materialize_zotero_to_drive", "Sincronizando anexos do Zotero para o Drive", "Verificando anexos ausentes no Drive..."),
            ("reconcile_collections", "Reconciliando coleções com o Drive", "Reconciliando coleções com o Drive..."),
            ("prune_collections", "Limpando coleções substituídas", "Limpando coleções substituídas..."),
            ("web_cache", "Atualizando cache de leitura web", "Atualizando cache de leitura web..."),
        ]
        now_ms = 1797933660000  # 2026-12-22T10:01:00Z
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            for phase, stage, label in post_scan_cases:
                with self.subTest(phase=phase):
                    snapshot = {
                        "schemaVersion": 1,
                        "state": "running",
                        "stage": stage,
                        "phase": phase,
                        "updatedAt": "2026-12-22T10:00:30Z",
                        "progress": {"processed": 40, "total": 40},
                        "phaseProgress": {"mode": "indeterminate", "label": label},
                        "counts": {"added": 2, "existing": 38},
                    }
                    rendered = self._run_status_harness(
                        home,
                        {"mode": "render", "snapshot": snapshot, "nowMs": now_ms},
                    )
                    self.assertEqual(rendered["title"], "Synchronization in progress")
                    self.assertEqual(rendered["stage"], stage)
                    self.assertFalse(rendered["progressHidden"])
                    self.assertFalse(rendered["progressHasValueAttr"])
                    self.assertEqual(rendered["progressLabel"], label)
                    self.assertNotIn("100%", rendered["progressLabel"])
                    self.assertNotIn("PDFs processados: 40 de 40", rendered["progressLabel"])
                    self.assertTrue(rendered["alertHidden"])

    def test_status_window_renders_determinate_downloads_and_avoids_false_stale_over_15_min(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to test bootstrap.js status window")
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            script = textwrap.dedent(
                """
                const assert = require("assert");
                const fs = require("fs");
                const vm = require("vm");

                const bootstrapPath = process.argv[1];
                const homeDir = process.argv[2];

                function makeElement(tagName) {
                    const attrs = new Map();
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
                        get firstChild() { return this.children[0] || null; },
                        appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
                        remove() {},
                        setAttribute(n, v) { attrs.set(n, String(v)); },
                        getAttribute(n) { return attrs.has(n) ? attrs.get(n) : null; },
                        hasAttribute(n) { return attrs.has(n); },
                        removeAttribute(n) { attrs.delete(n); if (n === "value") this.value = undefined; },
                        focus() {},
                        classList: {
                            toggle(cls, force) {
                                const parts = new Set(String(el.className || "").split(/\\s+/).filter(Boolean));
                                const shouldAdd = force === undefined ? !parts.has(cls) : Boolean(force);
                                if (shouldAdd) parts.add(cls); else parts.delete(cls);
                                el.className = Array.from(parts).join(" ");
                                return shouldAdd;
                            },
                            contains(cls) { return String(el.className || "").split(/\\s+/).includes(cls); },
                        },
                        addEventListener() {},
                    };
                    return el;
                }

                const head = makeElement("head");
                const body = makeElement("body");
                const doc = {
                    documentElement: makeElement("html"),
                    title: "",
                    head,
                    body,
                    createElement: makeElement,
                    getElementById() { return null; },
                };
                const win = { document: doc, setInterval() { return 1; }, clearInterval() {}, close() {} };
                const sandbox = {
                    console, Map, Set, Date, Number, Error, JSON, String, Array, Boolean, Math,
                    Ci: { nsIFile: "nsIFile" },
                    Cc: { "@mozilla.org/file/local;1": { createInstance: () => ({ initWithPath() {}, exists: () => false }) } },
                    Services: { dirsvc: { get: () => ({ path: homeDir }) } },
                    Zotero: {
                        debug() {},
                        logError() {},
                        File: {
                            pathToFile: (p) => ({ path: p, exists: () => false }),
                            async getContentsAsync() { throw Object.assign(new Error("missing"), { name: "NotFoundError" }); },
                        },
                    },
                };
                vm.createContext(sandbox);
                vm.runInContext(fs.readFileSync(bootstrapPath, "utf8"), sandbox, { filename: bootstrapPath });

                (async () => {
                    const statusState = { window: win, timer: null, refreshing: false };
                    sandbox.buildStatusWindow(statusState);
                    await new Promise(r => setImmediate(r));

                    const baseMs = Date.parse("2026-12-22T10:00:00Z");

                    // 1. Simulate a 20-minute download batch refreshing updatedAt every 4 minutes.
                    const steps = [
                        { completed: 1, minute: 1, pct: 4 },
                        { completed: 5, minute: 5, pct: 20 },
                        { completed: 10, minute: 9, pct: 40 },
                        { completed: 15, minute: 13, pct: 60 },
                        { completed: 20, minute: 17, pct: 80 },
                        { completed: 25, minute: 20, pct: 100 },
                    ];
                    for (const step of steps) {
                        const updatedMs = baseMs + step.minute * 60 * 1000;
                        const nowMs = updatedMs + 30 * 1000;
                        const snap = {
                            schemaVersion: 1,
                            state: "running",
                            stage: `Baixando anexo ${step.completed} de 25`,
                            phase: "materialize_downloads",
                            updatedAt: new Date(updatedMs).toISOString(),
                            progress: { processed: 40, total: 40 },
                            phaseProgress: {
                                mode: "determinate",
                                completed: step.completed,
                                total: 25,
                                label: "Anexos baixados",
                            },
                            counts: { added: 2, existing: 38 },
                        };
                        const changed = sandbox.renderStatusWindow(statusState, snap, nowMs);
                        assert.strictEqual(changed, true, `step ${step.completed} should re-render`);
                        assert.strictEqual(statusState.title.textContent, "Synchronization in progress");
                        assert.strictEqual(statusState.progress.hasAttribute("value"), true);
                        assert.strictEqual(statusState.progress.value, step.pct);
                        assert.strictEqual(
                            statusState.progressLabel.textContent,
                            `Anexos baixados: ${step.completed} of 25 (${step.pct}%)`
                        );
                        assert.strictEqual(statusState.alertBox.hidden, true);
                    }

                    // 2. Render-key invalidation when only phaseProgress changes (identical progress/counts/stage/updatedAt).
                    const fixedTs = new Date(baseMs + 21 * 60 * 1000).toISOString();
                    const fixedNow = baseMs + 21 * 60 * 1000 + 5000;
                    const snapA = {
                        schemaVersion: 1,
                        state: "running",
                        stage: "Pós-processamento",
                        phase: "reconcile_collections",
                        updatedAt: fixedTs,
                        progress: { processed: 40, total: 40 },
                        phaseProgress: { mode: "indeterminate", label: "Reconciliando coleções com o Drive..." },
                        counts: { added: 2, existing: 38 },
                    };
                    const snapB = {
                        schemaVersion: 1,
                        state: "running",
                        stage: "Pós-processamento",
                        phase: "prune_collections",
                        updatedAt: fixedTs,
                        progress: { processed: 40, total: 40 },
                        phaseProgress: { mode: "indeterminate", label: "Limpando coleções substituídas..." },
                        counts: { added: 2, existing: 38 },
                    };
                    assert.strictEqual(sandbox.renderStatusWindow(statusState, snapA, fixedNow), true);
                    assert.strictEqual(statusState.progress.hasAttribute("value"), false);
                    assert.strictEqual(statusState.progressLabel.textContent, "Reconciliando coleções com o Drive...");

                    assert.strictEqual(sandbox.renderStatusWindow(statusState, snapB, fixedNow), true);
                    assert.strictEqual(statusState.progress.hasAttribute("value"), false);
                    assert.strictEqual(statusState.progressLabel.textContent, "Limpando coleções substituídas...");

                    // 3. Genuine >15-minute hang during post-scan phase still triggers stale warning.
                    const hangNow = Date.parse(fixedTs) + 16 * 60 * 1000;
                    assert.strictEqual(sandbox.renderStatusWindow(statusState, snapB, hangNow), true);
                    assert.strictEqual(statusState.title.textContent, "Synchronization possibly interrupted");
                    assert.strictEqual(statusState.alertBox.hidden, false);
                    assert.strictEqual(statusState.alertTitle.textContent, "No updates for more than 15 minutes.");
                    assert.strictEqual(statusState.openLogButton.classList.contains("is-highlighted"), true);

                    // 4. Clean transition to terminal completed state.
                    const completedSnap = {
                        schemaVersion: 1,
                        state: "completed",
                        stage: "Sincronização finalizada",
                        phase: "completed",
                        updatedAt: new Date(hangNow + 1000).toISOString(),
                        completedAt: new Date(hangNow + 1000).toISOString(),
                        progress: { processed: 40, total: 40 },
                        counts: { added: 2, existing: 38 },
                    };
                    assert.strictEqual(sandbox.renderStatusWindow(statusState, completedSnap, hangNow + 2000), true);
                    assert.strictEqual(statusState.title.textContent, "Last synchronization completed");
                    assert.strictEqual(statusState.progress.hasAttribute("value"), true);
                    assert.strictEqual(statusState.progress.value, 100);
                    assert.strictEqual(statusState.progressLabel.textContent, "PDFs processed: 40 of 40 (100%)");
                    assert.strictEqual(statusState.alertBox.hidden, true);
                })().catch(err => {
                    console.error(err);
                    process.exit(1);
                });
                """
            )
            proc = subprocess.run(
                [node, "-e", script, str(PLUGIN_BOOTSTRAP_PATH), str(home)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Phase-scoped UI lifecycle test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

    def test_status_window_falls_back_cleanly_for_legacy_snapshot_without_phase_metadata(self):
        now_ms = 1797933660000  # 2026-12-22T10:01:00Z
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            legacy_snapshot = {
                "schemaVersion": 1,
                "state": "running",
                "stage": "Processando PDF 12 de 40",
                "updatedAt": "2026-12-22T10:00:30Z",
                "progress": {"processed": 12, "total": 40},
                "counts": {"added": 1, "existing": 11},
            }
            rendered = self._run_status_harness(
                home,
                {"mode": "render", "snapshot": legacy_snapshot, "nowMs": now_ms},
            )

        self.assertEqual(rendered["title"], "Synchronization in progress")
        self.assertEqual(rendered["stage"], "Processando PDF 12 de 40")
        self.assertTrue(rendered["progressHasValueAttr"])
        self.assertEqual(rendered["progressValue"], 30)
        self.assertEqual(rendered["progressLabel"], "PDFs processed: 12 of 40 (30%)")
        self.assertTrue(rendered["alertHidden"])

