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


def _find_chromium_binary():
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        binary = shutil.which(candidate)
        if binary:
            return binary
    return None


class SyncStatusTests(unittest.TestCase):
    """Verify the local status snapshot consumed by the Zotero extension."""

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
                    addEventListener(event, fn) {
                        this.listeners[event] = fn;
                    },
                };
                return el;
            }

            const body = makeElement("body");
            body.appendChild(makeElement("div"));
            const doc = {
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

            function parseStyleMap(cssText) {
                const map = {};
                for (const decl of String(cssText || "").split(";")) {
                    const colon = decl.indexOf(":");
                    if (colon < 0) continue;
                    const prop = decl.slice(0, colon).trim().toLowerCase();
                    const val = decl.slice(colon + 1).trim().toLowerCase().replace(/\\s+/g, " ");
                    if (prop) map[prop] = val;
                }
                return map;
            }

            // Body must not hardcode min-width: 430px and must allow shrinking to 0.
            assert(!body.style.cssText.includes("430px"), `body still has 430px: ${body.style.cssText}`);
            assert.strictEqual(parseStyleMap(body.style.cssText)["min-width"], "0", `body missing min-width: 0: ${body.style.cssText}`);

            // Main grid container must constrain its single track and width.
            const main = body.children.find((c) => c.tagName === "main");
            assert(main, "main element must exist");
            const mainStyle = parseStyleMap(main.style.cssText);
            assert.strictEqual(mainStyle["box-sizing"], "border-box", `main missing box-sizing: ${main.style.cssText}`);
            assert.strictEqual(mainStyle["width"], "100%", `main missing width: 100%: ${main.style.cssText}`);
            assert.strictEqual(
                mainStyle["grid-template-columns"],
                "minmax(0, 1fr)",
                `main missing grid-template-columns: minmax(0, 1fr): ${main.style.cssText}`
            );

            // Text elements must shrink and wrap long unbroken paths/errors.
            for (const key of ["title", "stage", "progressLabel", "counts", "details", "updated"]) {
                const el = statusState[key];
                assert(el, `statusState.${key} must exist`);
                const elStyle = parseStyleMap(el.style.cssText);
                assert.strictEqual(elStyle["min-width"], "0", `${key} missing min-width: 0: ${el.style.cssText}`);
                assert.strictEqual(
                    elStyle["overflow-wrap"],
                    "anywhere",
                    `${key} missing overflow-wrap: anywhere: ${el.style.cssText}`
                );
            }

            // Footer must wrap controls cleanly within narrow viewports.
            const footer = main.children.find((c) => c.tagName === "footer");
            assert(footer, "footer element must exist");
            const footerStyle = parseStyleMap(footer.style.cssText);
            assert.strictEqual(footerStyle["display"], "flex", `footer missing display: flex: ${footer.style.cssText}`);
            assert.strictEqual(footerStyle["flex-wrap"], "wrap", `footer missing flex-wrap: wrap: ${footer.style.cssText}`);
            assert.strictEqual(footerStyle["min-width"], "0", `footer missing min-width: 0: ${footer.style.cssText}`);

            const closeButton = footer.children.find((c) => c.tagName === "button");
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

