var ENDPOINTS = [];
var STATUS_MENU_ID = "zotero-sync-recognizer-status-menuitem";
var STATUS_WINDOWS = new Map();
var STATUS_WINDOW_NAME = "zotero-sync-recognizer-status";
var STATUS_POLL_INTERVAL_MS = 2000;

function log(msg) {
	Zotero.debug("Zotero Sync Recognizer: " + msg);
}

function respondJSON(sendResponseCallback, status, payload) {
	sendResponseCallback(status, "application/json", JSON.stringify(payload));
}

async function getItemByLibraryAndKey(libraryID, key) {
	let item;
	if (Zotero.Items.getByLibraryAndKeyAsync) {
		item = await Zotero.Items.getByLibraryAndKeyAsync(libraryID, key);
	}
	else if (Zotero.Items.getByLibraryAndKey) {
		item = Zotero.Items.getByLibraryAndKey(libraryID, key);
	}
	else {
		throw new Error("Zotero.Items.getByLibraryAndKeyAsync indisponível");
	}
	if (item && Zotero.Items.getAsync) {
		return Zotero.Items.getAsync(item.id);
	}
	return item;
}

async function getItemByID(itemID) {
	if (!itemID) {
		return null;
	}
	if (Zotero.Items.getAsync) {
		return Zotero.Items.getAsync(itemID);
	}
	if (Zotero.Items.get) {
		return Zotero.Items.get(itemID);
	}
	throw new Error("Zotero.Items.getAsync indisponível");
}

async function getCollectionByLibraryAndKey(libraryID, key) {
	if (!key) {
		return null;
	}
	if (Zotero.Collections.getByLibraryAndKeyAsync) {
		return Zotero.Collections.getByLibraryAndKeyAsync(libraryID, key);
	}
	if (Zotero.Collections.getByLibraryAndKey) {
		return Zotero.Collections.getByLibraryAndKey(libraryID, key);
	}
	throw new Error("Zotero.Collections.getByLibraryAndKeyAsync indisponível");
}



function parsePayload(postData) {
	if (!postData) {
		return {};
	}
	if (typeof postData == "string") {
		return JSON.parse(postData);
	}
	if (postData.data && typeof postData.data == "string") {
		return JSON.parse(postData.data);
	}
	return postData;
}

function stripCopyMarkers(value) {
	let cleaned = (value || "").trim();
	let previous = null;
	while (cleaned && cleaned !== previous) {
		previous = cleaned;
		cleaned = cleaned.replace(/^\s*(?:c[oó]pia\s+de|copy\s+of)\s+/i, "").trim();
	}
	cleaned = cleaned.replace(/(?:\s*\(\d+\)|\s+1)\s*$/i, "").trim();
	return cleaned.replace(/\s+/g, " ").trim();
}

function fallbackParentTitleFromAttachment(item) {
	let title = (item.getField && item.getField("title")) || "";
	let filename = item.attachmentFilename || "";
	let source = title && title !== "PDF" ? title : filename;
	if (!source) {
		return "";
	}
	source = stripCopyMarkers(source);
	source = source.replace(/\.pdf$/i, "");
	return source.trim();
}

async function createFallbackParent(item) {
	let title = fallbackParentTitleFromAttachment(item);
	if (!title) {
		return null;
	}
	let parentItem = new Zotero.Item("document");
	parentItem.libraryID = item.libraryID;
	parentItem.setField("title", title);
	await parentItem.saveTx();

	let collections = item.getCollections();
	if (collections.length) {
		for (let collectionID of collections) {
			parentItem.addToCollection(collectionID);
		}
		await parentItem.saveTx();
	}
	item.parentID = parentItem.id;
	await item.saveTx();
	return parentItem;
}

async function revealItems(items) {
	if (!items.length) {
		return;
	}
	let win = Zotero.getMainWindow && Zotero.getMainWindow();
	if (!win || !win.ZoteroPane) {
		return;
	}
	try {
		if (typeof win.ZoteroPane.selectItems == "function") {
			await win.ZoteroPane.selectItems(items.map(item => item.id));
			return;
		}
		if (typeof win.ZoteroPane.selectItem == "function") {
			await win.ZoteroPane.selectItem(items[0].id);
		}
	}
	catch (e) {
		Zotero.logError(e);
	}
}

async function postRecognizeFallback(libraryID, attachments) {
	let createdParents = [];
	for (let item of attachments) {
		let latest = await getItemByLibraryAndKey(libraryID, item.key);
		if (!latest) {
			continue;
		}
		if (!latest.isTopLevelItem() || !latest.isAttachment()) {
			let parentItem = await getItemByID(latest.parentItemID || latest.parentID);
			if (parentItem) {
				createdParents.push({
					attachmentKey: item.key,
					parentKey: parentItem.key,
					parentTitle: parentItem.getField("title"),
					source: "recognized",
				});
			}
			continue;
		}
		let parentItem = await createFallbackParent(latest);
		if (!parentItem) {
			continue;
		}
		createdParents.push({
			attachmentKey: item.key,
			parentKey: parentItem.key,
			parentTitle: parentItem.getField("title"),
			source: "fallback",
		});
	}
	if (createdParents.length) {
		let parentItems = [];
		for (let parent of createdParents) {
			let item = await getItemByLibraryAndKey(libraryID, parent.parentKey);
			if (item) {
				parentItems.push(item);
			}
		}
		await revealItems(parentItems);
	}
	return createdParents;
}

function createImportValidationError(message) {
	let error = new Error(message);
	error.statusCode = 400;
	return error;
}

function stripTrailingSeparators(filePath) {
	let normalized = String(filePath || "");
	while (normalized.length > 1 && (normalized.endsWith("/") || normalized.endsWith("\\"))) {
		normalized = normalized.slice(0, -1);
	}
	return normalized;
}

function getPathSeparator(filePath) {
	return String(filePath || "").includes("\\") ? "\\" : "/";
}

async function hasPdfHeader(file) {
	if (typeof IOUtils != "undefined" && IOUtils && typeof IOUtils.read == "function") {
		let bytes = await IOUtils.read(file.path, { maxBytes: 5 });
		return bytes && bytes.length >= 5
			&& bytes[0] === 0x25
			&& bytes[1] === 0x50
			&& bytes[2] === 0x44
			&& bytes[3] === 0x46
			&& bytes[4] === 0x2d;
	}
	if (typeof Cc != "undefined" && typeof Ci != "undefined" && Cc["@mozilla.org/network/file-input-stream;1"]) {
		let fis = Cc["@mozilla.org/network/file-input-stream;1"].createInstance(Ci.nsIFileInputStream);
		let bis = Cc["@mozilla.org/binaryinputstream;1"].createInstance(Ci.nsIBinaryInputStream);
		try {
			fis.init(file, 0x01, 0, 0);
			bis.setInputStream(fis);
			if (bis.available() < 5) {
				return false;
			}
			return bis.readBytes(5) === "%PDF-";
		}
		finally {
			try {
				bis.close();
			}
			catch (_closeError) {}
			try {
				fis.close();
			}
			catch (_closeError) {}
		}
	}
	if (Zotero.File && typeof Zotero.File.getContentsAsync == "function") {
		let raw = await Zotero.File.getContentsAsync(file.path);
		return typeof raw == "string" && raw.startsWith("%PDF-");
	}
	return false;
}

async function validateStagedPdfPath(filePath) {
	if (typeof filePath != "string" || !filePath.trim()) {
		throw createImportValidationError("filePath é obrigatório");
	}
	if (filePath.includes("\0")) {
		throw createImportValidationError("filePath inválido: somente arquivos PDF regulares no diretório de staging são permitidos");
	}

	let invalidPathMessage = "filePath inválido: somente arquivos PDF regulares no diretório de staging são permitidos";
	let stagingInfo = getDesktopImportStagingRoot();
	if (!stagingInfo.exists) {
		throw createImportValidationError(invalidPathMessage);
	}

	let candidate;
	try {
		candidate = Zotero.File.pathToFile(filePath);
	}
	catch (_e) {
		throw createImportValidationError(invalidPathMessage);
	}
	if (!candidate || !candidate.exists()) {
		throw createImportValidationError(invalidPathMessage);
	}

	let rawStagingRoot = stripTrailingSeparators(stagingInfo.rawPath);
	let canonicalStagingRoot = stripTrailingSeparators(stagingInfo.canonicalPath);

	// Reject symlinks on the target file and any parent directory inside staging before normalizing.
	let current = candidate;
	let depth = 0;
	while (current) {
		if (depth >= 128) {
			throw createImportValidationError(invalidPathMessage);
		}
		if (typeof current.isSymlink == "function" && current.isSymlink()) {
			throw createImportValidationError(invalidPathMessage);
		}
		let currentPath = stripTrailingSeparators(current.path);
		if (currentPath === rawStagingRoot || currentPath === canonicalStagingRoot) {
			break;
		}
		let parent = current.parent;
		if (!parent || stripTrailingSeparators(parent.path) === currentPath) {
			break;
		}
		current = parent;
		depth += 1;
	}

	if (typeof candidate.isFile != "function" || !candidate.isFile()) {
		throw createImportValidationError(invalidPathMessage);
	}

	try {
		if (typeof candidate.normalize == "function") {
			candidate.normalize();
		}
	}
	catch (_e) {
		throw createImportValidationError(invalidPathMessage);
	}

	let canonicalCandidatePath = candidate.path;
	let sep = getPathSeparator(canonicalStagingRoot);
	if (!canonicalCandidatePath.startsWith(canonicalStagingRoot + sep)) {
		throw createImportValidationError(invalidPathMessage);
	}

	let leafName = candidate.leafName || canonicalCandidatePath.split(/[\\/]/).pop() || "";
	if (!/\.pdf$/i.test(leafName)) {
		throw createImportValidationError(invalidPathMessage);
	}

	let validPdf = false;
	try {
		validPdf = await hasPdfHeader(candidate);
	}
	catch (_e) {
		validPdf = false;
	}
	if (!validPdf) {
		throw createImportValidationError(invalidPathMessage);
	}

	return canonicalCandidatePath;
}

async function importAttachment(payload) {
	if (!payload || typeof payload != "object") {
		throw createImportValidationError("filePath é obrigatório");
	}
	let libraryID = payload.libraryID || Zotero.Libraries.userLibraryID;
	let filePath = await validateStagedPdfPath(payload.filePath);
	let parentKey = payload.parentKey || "";
	let collectionKey = payload.collectionKey || "";
	let title = payload.title;
	let autoRecognize = payload.autoRecognize !== false;

	let options = {
		file: filePath,
		libraryID,
	};
	if (title) {
		options.title = title;
	}
	let parentItem = null;
	if (parentKey) {
		parentItem = await getItemByLibraryAndKey(libraryID, parentKey);
		if (!parentItem) {
			throw new Error("parentKey não encontrado");
		}
		options.parentItemID = parentItem.id;
	}
	else if (collectionKey) {
		let collection = await getCollectionByLibraryAndKey(libraryID, collectionKey);
		if (!collection) {
			throw new Error(`Collection ${collectionKey} not found for item ${libraryID}/${parentKey || 'null'}`);
		}
		options.collections = [collection.id];
	}

	let attachment = await Zotero.Attachments.importFromFile(options);
	let result = {
		attachmentKey: attachment.key,
		attachmentTitle: attachment.getField("title"),
		attachmentFilename: attachment.attachmentFilename || "",
		parentKey: parentItem ? parentItem.key : "",
		parentTitle: parentItem ? parentItem.getField("title") : "",
		fallbackParents: [],
		fallbackPending: false,
	};

	if (!parentItem && !autoRecognize) {
		// Em --headless, consultar o item imediatamente após importFromFile pode
		// bloquear a transação do Zotero. A próxima sincronização o reconhece
		// quando o item já estiver totalmente materializado.
		log("Importação headless concluída; pai fallback pendente: " + attachment.key);
		result.fallbackPending = true;
	}
	else if (!parentItem && Zotero.RecognizeDocument.canRecognize(attachment)) {
		await Zotero.RecognizeDocument.recognizeItems([attachment]);
		result.fallbackParents = await postRecognizeFallback(libraryID, [attachment]);
		if (result.fallbackParents.length) {
			let latestAttachment = await getItemByLibraryAndKey(libraryID, attachment.key);
			result.attachmentTitle = latestAttachment ? latestAttachment.getField("title") : result.attachmentTitle;
			result.attachmentFilename = latestAttachment ? latestAttachment.attachmentFilename : result.attachmentFilename;
			result.parentKey = result.fallbackParents[0].parentKey;
			result.parentTitle = result.fallbackParents[0].parentTitle;
		}
	}

	return result;
}

async function discardStandaloneAttachment(payload) {
	let libraryID = payload.libraryID || Zotero.Libraries.userLibraryID;
	let item = await getItemByLibraryAndKey(libraryID, payload.itemKey || "");
	if (!item || !item.isAttachment() || !item.isTopLevelItem()) {
		throw new Error("Somente anexos standalone podem ser descartados");
	}
	await item.eraseTx();
	return { discarded: item.key };
}

function createXULElement(doc, name) {
	return doc.createXULElement ? doc.createXULElement(name) : doc.createElement(name);
}

function getStatusSnapshotPath() {
	let home = Services.dirsvc.get("Home", Ci.nsIFile).path;
	return home + "/.cache/zotero_sync_webdav/sync_status.json";
}

function getDesktopImportStagingRoot() {
	let home = Services.dirsvc.get("Home", Ci.nsIFile).path;
	let rawPath = stripTrailingSeparators(home) + "/.cache/zotero_sync_webdav/logs/desktop-import-staging";
	let dir = Zotero.File.pathToFile(rawPath);
	let exists = Boolean(dir && typeof dir.exists == "function" && dir.exists() && typeof dir.isDirectory == "function" && dir.isDirectory());
	if (exists && typeof dir.normalize == "function") {
		dir.normalize();
	}
	return {
		exists,
		rawPath,
		canonicalPath: dir ? dir.path : rawPath,
	};
}

async function readSyncStatusSnapshot() {
	try {
		let raw = await Zotero.File.getContentsAsync(getStatusSnapshotPath());
		let snapshot = JSON.parse(raw);
		if (!snapshot || typeof snapshot != "object") {
			throw new Error("O arquivo de status não contém um objeto JSON.");
		}
		return snapshot;
	}
	catch (error) {
		return {
			state: "unavailable",
			message: error && error.message ? error.message : String(error),
		};
	}
}

function statusTitle(state) {
	switch (state) {
		case "running":
			return "Sincronização em andamento";
		case "completed":
			return "Última sincronização concluída";
		case "failed":
			return "Sincronização interrompida";
		default:
			return "Status indisponível";
	}
}

function formatTimestamp(value) {
	if (!value) {
		return "Sem execução concluída registrada.";
	}
	let timestamp = new Date(value);
	return isNaN(timestamp.getTime()) ? value : timestamp.toLocaleString();
}

function appendStatusElement(doc, parent, name, text) {
	let element = doc.createElement(name);
	if (text) {
		element.textContent = text;
	}
	parent.appendChild(element);
	return element;
}

function renderStatusWindow(statusState, snapshot) {
	let unavailable = snapshot.state == "unavailable";
	let progress = snapshot.progress || {};
	let counts = snapshot.counts || {};
	let processed = Number(progress.processed || 0);
	let total = Number(progress.total || 0);
	let percent = total > 0 ? Math.min(100, Math.round((processed / total) * 100)) : 0;

	statusState.title.textContent = statusTitle(snapshot.state);
	statusState.stage.textContent = unavailable
		? "O sincronizador ainda não publicou um status local."
		: (snapshot.stage || "Aguardando próxima atualização.");
	statusState.progress.hidden = unavailable;
	statusState.progress.value = percent;
	statusState.progressLabel.textContent = unavailable
		? "Abra o log se o sincronizador não estiver em execução."
		: (total > 0 ? "PDFs processados: " + processed + " de " + total + " (" + percent + "%)" : "Nenhum PDF em processamento.");
	statusState.counts.textContent = unavailable
		? "Motivo: " + (snapshot.message || "snapshot ausente")
		: "Erros: " + Number(counts.errors || 0)
			+ "  |  Bloqueios de duplicata: " + Number(counts.duplicateBlocks || 0)
			+ "  |  Revisões: " + Number(counts.duplicateReview || 0);
	statusState.details.textContent = unavailable
		? "Esta janela é somente leitura e nunca inicia uma sincronização."
		: (snapshot.lastError
			? "Último erro: " + snapshot.lastError
			: "Adicionados: " + Number(counts.added || 0)
				+ "  |  Existentes: " + Number(counts.existing || 0)
				+ "  |  Grupos duplicados: " + Number(counts.duplicateGroups || 0));
	statusState.updated.textContent = "Atualizado: " + formatTimestamp(snapshot.updatedAt || snapshot.completedAt);
}

async function refreshStatusWindow(statusState) {
	if (!statusState.title || statusState.refreshing) {
		return;
	}
	statusState.refreshing = true;
	try {
		renderStatusWindow(statusState, await readSyncStatusSnapshot());
	}
	finally {
		statusState.refreshing = false;
	}
}

function stopStatusPolling(statusState) {
	if (statusState.timer) {
		statusState.window.clearInterval(statusState.timer);
		statusState.timer = null;
	}
}

function buildStatusWindow(statusState) {
	let doc = statusState.window.document;
	let body = doc.body;
	if (!body) {
		throw new Error("Janela de status sem corpo de documento.");
	}
	doc.title = "Status da sincronização Zotero";
	while (body.firstChild) {
		body.firstChild.remove();
	}
	body.style.cssText = "font: menu; margin: 0; min-width: 430px;";
	let main = appendStatusElement(doc, body, "main");
	main.style.cssText = "display: grid; gap: 14px; padding: 20px;";
	statusState.title = appendStatusElement(doc, main, "h1");
	statusState.title.style.cssText = "font-size: 1.15rem; margin: 0;";
	statusState.stage = appendStatusElement(doc, main, "p");
	statusState.progress = appendStatusElement(doc, main, "progress");
	statusState.progress.max = 100;
	statusState.progress.value = 0;
	statusState.progress.style.width = "100%";
	statusState.progressLabel = appendStatusElement(doc, main, "p");
	statusState.counts = appendStatusElement(doc, main, "p");
	statusState.counts.style.cssText = "margin: 0;";
	statusState.details = appendStatusElement(doc, main, "p");
	statusState.details.style.overflowWrap = "anywhere";
	statusState.updated = appendStatusElement(doc, main, "p");
	statusState.updated.style.cssText = "color: #6a6a6a; font-size: 0.9em; margin: 0;";
	let footer = appendStatusElement(doc, main, "footer");
	footer.style.cssText = "display: flex; justify-content: flex-end;";
	let closeButton = appendStatusElement(doc, footer, "button", "Fechar");
	closeButton.addEventListener("click", () => statusState.window.close());
	refreshStatusWindow(statusState);
	statusState.timer = statusState.window.setInterval(
		() => refreshStatusWindow(statusState),
		STATUS_POLL_INTERVAL_MS
	);
}

function openStatusWindow(win) {
	let existing = STATUS_WINDOWS.get(win);
	if (existing && !existing.window.closed) {
		existing.window.focus();
		return;
	}
	try {
		let statusState = {
			window: win.openDialog(
				"about:blank",
				STATUS_WINDOW_NAME,
				"chrome,dialog=no,resizable,centerscreen,width=500,height=380"
			),
			timer: null,
			refreshing: false,
		};
		STATUS_WINDOWS.set(win, statusState);
		let setup = () => {
			try {
				buildStatusWindow(statusState);
			}
			catch (error) {
				Zotero.logError(error);
				log("falha ao renderizar janela de status: " + (error && error.message ? error.message : error));
			}
		};
		if (statusState.window.document.readyState == "complete") {
			setup();
		}
		else {
			statusState.window.addEventListener("load", setup, { once: true });
		}
		statusState.window.addEventListener("unload", () => {
			stopStatusPolling(statusState);
			STATUS_WINDOWS.delete(win);
		}, { once: true });
	}
	catch (error) {
		Zotero.logError(error);
		log("falha ao abrir janela de status: " + (error && error.message ? error.message : error));
	}
}

function installStatusMenu(win) {
	let doc = win.document;
	if (doc.getElementById(STATUS_MENU_ID)) {
		return;
	}
	let toolsPopup = doc.getElementById("menu_ToolsPopup");
	if (!toolsPopup) {
		log("menu Ferramentas não encontrado; status não instalado.");
		return;
	}
	let item = createXULElement(doc, "menuitem");
	item.id = STATUS_MENU_ID;
	item.setAttribute("label", "Status da sincronização Zotero");
	item.addEventListener("command", () => openStatusWindow(win));
	toolsPopup.appendChild(item);
}

function removeStatusUI(win) {
	let statusState = STATUS_WINDOWS.get(win);
	if (statusState && !statusState.window.closed) {
		statusState.window.close();
	}
	STATUS_WINDOWS.delete(win);
	let menuItem = win.document.getElementById(STATUS_MENU_ID);
	if (menuItem) {
		menuItem.remove();
	}
}

function installEndpoints() {
	var pingPath = "/zoteroSyncRecognize/ping";
	var recognizePath = "/zoteroSyncRecognize/recognize";
	var importPath = "/zoteroSyncRecognize/import";
	var discardPath = "/zoteroSyncRecognize/discard";

	var PingEndpoint = Zotero.Server.Endpoints[pingPath] = function () {};
	PingEndpoint.prototype = {
		supportedMethods: ["GET", "POST"],
		init: function (_data, sendResponseCallback) {
			respondJSON(sendResponseCallback, 200, { ok: true, plugin: "zotero-sync-recognizer" });
		}
	};

	var RecognizeEndpoint = Zotero.Server.Endpoints[recognizePath] = function () {};
	RecognizeEndpoint.prototype = {
		supportedMethods: ["POST"],
		init: function (postData, sendResponseCallback) {
			(async () => {
				try {
					let payload = parsePayload(postData);
					let libraryID = payload.libraryID || Zotero.Libraries.userLibraryID;
					let autoRecognize = payload.autoRecognize !== false;
					let itemKeys = Array.isArray(payload.itemKeys) ? payload.itemKeys : [];
					let items = [];
					let skipped = [];

					for (let key of itemKeys) {
						let item = await getItemByLibraryAndKey(libraryID, key);
						if (!item) {
							skipped.push({ key, reason: "not_found" });
							continue;
						}
						if (!Zotero.RecognizeDocument.canRecognize(item)) {
							skipped.push({ key, reason: "not_recognizable" });
							continue;
						}
						items.push(item);
					}

					if (autoRecognize && items.length) {
						await Zotero.RecognizeDocument.recognizeItems(items);
					}

					let createdParents = await postRecognizeFallback(libraryID, items);
					respondJSON(sendResponseCallback, 200, {
						requested: itemKeys.length,
						processed: items.length,
						fallbackParents: createdParents.length,
						skipped: skipped.length,
						details: skipped,
						createdParents,
					});
				}
				catch (e) {
					Zotero.logError(e);
					respondJSON(sendResponseCallback, 500, {
						error: e && e.message ? e.message : String(e),
					});
				}
			})();
		}
	};

	var ImportEndpoint = Zotero.Server.Endpoints[importPath] = function () {};
	ImportEndpoint.prototype = {
		supportedMethods: ["POST"],
		init: function (postData, sendResponseCallback) {
			(async () => {
				try {
					let payload = parsePayload(postData);
					let result = await importAttachment(payload);
					respondJSON(sendResponseCallback, 200, result);
				}
				catch (e) {
					let status = (e && e.statusCode) || 500;
					if (status >= 500) {
						Zotero.logError(e);
					}
					respondJSON(sendResponseCallback, status, {
						error: e && e.message ? e.message : String(e),
					});
				}
			})();
		}
	};

	var DiscardEndpoint = Zotero.Server.Endpoints[discardPath] = function () {};
	DiscardEndpoint.prototype = {
		supportedMethods: ["POST"],
		init: function (postData, sendResponseCallback) {
			(async () => {
				try {
					let result = await discardStandaloneAttachment(parsePayload(postData));
					respondJSON(sendResponseCallback, 200, result);
				}
				catch (e) {
					Zotero.logError(e);
					respondJSON(sendResponseCallback, 500, {
						error: e && e.message ? e.message : String(e),
					});
				}
			})();
		}
	};

	ENDPOINTS = [pingPath, recognizePath, importPath, discardPath];
}

function removeEndpoints() {
	for (let path of ENDPOINTS) {
		delete Zotero.Server.Endpoints[path];
	}
	ENDPOINTS = [];
}


function install() {}

function startup() {
	installEndpoints();
	for (let win of Zotero.getMainWindows()) {
		installStatusMenu(win);
	}
	log("started");
}

function onMainWindowLoad({ window }) {
	installStatusMenu(window);
}

function onMainWindowUnload({ window }) {
	removeStatusUI(window);
}

function shutdown() {
	for (let win of Zotero.getMainWindows()) {
		removeStatusUI(win);
	}
	removeEndpoints();
	log("stopped");
}

function uninstall() {}
