var ENDPOINTS = [];
var STATUS_MENU_ID = "zotero-sync-recognizer-status-menuitem";
var STATUS_WINDOWS = new Map();
var STATUS_WINDOW_NAME = "zotero-sync-recognizer-status";
var STATUS_POLL_INTERVAL_MS = 2000;
var PLUGIN_AUTH_HEADER = "x-zotero-sync-token";
var PLUGIN_AUTH_TOKEN_REL_PATH = "/.config/zotero_sync_webdav/plugin_auth_token";
var IMPORT_STAGING_REL_PATH = "/.cache/zotero_sync_webdav/logs/desktop-import-staging";
var LOOPBACK_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$/i;
var LOOKUP_CONCURRENCY = 8;

function log(msg) {
	Zotero.debug("Zotero Sync Recognizer: " + msg);
}

function respondJSON(sendResponseCallback, status, payload) {
	sendResponseCallback(status, "application/json", JSON.stringify(payload));
}

function getHomeDir() {
	if (typeof Services != "undefined" && Services && Services.dirsvc) {
		try {
			return Services.dirsvc.get("Home", Ci.nsIFile).path || "";
		}
		catch (_e) {
			return "";
		}
	}
	return "";
}

function getPluginAuthTokenPath() {
	let home = getHomeDir();
	return home ? home + PLUGIN_AUTH_TOKEN_REL_PATH : "";
}

function getAllowedImportStagingDir() {
	if (typeof Zotero != "undefined" && Zotero && Zotero.Prefs && typeof Zotero.Prefs.get == "function") {
		try {
			let configured = Zotero.Prefs.get("extensions.zotero-sync-recognizer.stagingDir", true);
			if (typeof configured == "string" && configured.trim()) {
				return configured.trim();
			}
		}
		catch (_e) {
			// Ignore preference lookup errors and fall back to default staging path.
		}
	}
	let home = getHomeDir();
	return home ? home + IMPORT_STAGING_REL_PATH : "";
}

function normalizePosixPath(rawPath) {
	if (typeof rawPath != "string" || !rawPath || rawPath.includes("\0") || !rawPath.startsWith("/")) {
		return "";
	}
	let parts = rawPath.split("/");
	let resolved = [];
	for (let part of parts) {
		if (!part || part === ".") {
			continue;
		}
		if (part === "..") {
			resolved.pop();
		}
		else {
			resolved.push(part);
		}
	}
	return "/" + resolved.join("/");
}

function resolveRealPath(rawPath) {
	let normalized = normalizePosixPath(rawPath);
	if (!normalized) {
		return "";
	}
	if (typeof Cc != "undefined" && typeof Ci != "undefined" && Cc["@mozilla.org/file/local;1"]) {
		try {
			let file = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
			file.initWithPath(normalized);
			file.normalize();
			return normalizePosixPath(file.path);
		}
		catch (_e) {
			// Fall back to lexical normalization when path cannot be normalized via nsIFile.
		}
	}
	return normalized;
}

function isPathInsideDir(filePath, allowedDir) {
	let resolvedFile = resolveRealPath(filePath);
	let resolvedDir = resolveRealPath(allowedDir);
	if (!resolvedFile || !resolvedDir) {
		return false;
	}
	let prefix = resolvedDir.endsWith("/") ? resolvedDir : resolvedDir + "/";
	return resolvedFile.startsWith(prefix);
}

function generateRandomTokenHex(byteLength = 32) {
	let bytes = null;
	if (typeof crypto != "undefined" && crypto && typeof crypto.getRandomValues == "function") {
		bytes = new Uint8Array(byteLength);
		crypto.getRandomValues(bytes);
	}
	else if (typeof Cc != "undefined" && typeof Ci != "undefined" && Cc["@mozilla.org/security/random-generator;1"]) {
		let rng = Cc["@mozilla.org/security/random-generator;1"].getService(Ci.nsIRandomGenerator);
		bytes = rng.generateRandomBytes(byteLength);
	}
	else {
		throw new Error("Gerador criptográfico aleatório indisponível");
	}
	let hex = "";
	for (let i = 0; i < bytes.length; i++) {
		hex += bytes[i].toString(16).padStart(2, "0");
	}
	return hex;
}

async function readPluginAuthToken() {
	let tokenPath = getPluginAuthTokenPath();
	if (!tokenPath) {
		return "";
	}
	try {
		let raw = "";
		if (typeof IOUtils != "undefined" && IOUtils && typeof IOUtils.readUTF8 == "function") {
			raw = await IOUtils.readUTF8(tokenPath);
		}
		else if (Zotero.File && typeof Zotero.File.getContentsAsync == "function") {
			raw = await Zotero.File.getContentsAsync(tokenPath);
		}
		else {
			return "";
		}
		return typeof raw == "string" ? raw.trim() : "";
	}
	catch (_e) {
		return "";
	}
}

async function writePluginAuthTokenAtomic(token) {
	let tokenPath = getPluginAuthTokenPath();
	if (!tokenPath) {
		throw new Error("Caminho do token de autenticação indisponível");
	}
	let lastSlash = tokenPath.lastIndexOf("/");
	let dirPath = lastSlash > 0 ? tokenPath.slice(0, lastSlash) : "/";
	let payload = token + "\n";

	if (typeof IOUtils != "undefined" && IOUtils && typeof IOUtils.writeUTF8 == "function") {
		if (typeof IOUtils.makeDirectory == "function") {
			await IOUtils.makeDirectory(dirPath, { ignoreExisting: true, permissions: 0o700 });
		}
		if (typeof IOUtils.setPermissions == "function") {
			await IOUtils.setPermissions(dirPath, 0o700);
		}
		let tmpPath = tokenPath + ".tmp." + generateRandomTokenHex(8);
		await IOUtils.writeUTF8(tmpPath, payload);
		if (typeof IOUtils.setPermissions == "function") {
			await IOUtils.setPermissions(tmpPath, 0o600);
		}
		if (typeof IOUtils.move == "function") {
			await IOUtils.move(tmpPath, tokenPath);
		}
		else {
			await IOUtils.writeUTF8(tokenPath, payload);
		}
		if (typeof IOUtils.setPermissions == "function") {
			await IOUtils.setPermissions(tokenPath, 0o600);
		}
		return;
	}

	if (typeof Cc != "undefined" && typeof Ci != "undefined" && Cc["@mozilla.org/file/local;1"]) {
		let dir = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
		dir.initWithPath(dirPath);
		if (!dir.exists()) {
			dir.create(Ci.nsIFile.DIRECTORY_TYPE, 0o700);
		}
		dir.permissions = 0o700;

		let tmpFile = dir.clone();
		tmpFile.append("plugin_auth_token.tmp." + generateRandomTokenHex(8));
		let foStream = Cc["@mozilla.org/network/file-output-stream;1"].createInstance(Ci.nsIFileOutputStream);
		foStream.init(tmpFile, 0x02 | 0x08 | 0x20, 0o600, 0);
		try {
			foStream.write(payload, payload.length);
		}
		finally {
			foStream.close();
		}
		tmpFile.permissions = 0o600;
		tmpFile.moveTo(dir, "plugin_auth_token");
		return;
	}

	if (Zotero.File && typeof Zotero.File.putContentsAsync == "function") {
		await Zotero.File.putContentsAsync(tokenPath, payload);
		return;
	}

	throw new Error("API de escrita de arquivo indisponível para o token");
}

async function ensurePluginAuthToken() {
	let existing = await readPluginAuthToken();
	if (existing) {
		return existing;
	}
	let token = generateRandomTokenHex(32);
	await writePluginAuthTokenAtomic(token);
	return token;
}

function constantTimeEqual(a, b) {
	if (typeof a != "string" || typeof b != "string") {
		return false;
	}
	let maxLen = Math.max(a.length, b.length);
	let diff = a.length ^ b.length;
	for (let i = 0; i < maxLen; i++) {
		let ca = i < a.length ? a.charCodeAt(i) : 0;
		let cb = i < b.length ? b.charCodeAt(i) : 0;
		diff |= ca ^ cb;
	}
	return diff === 0 && a.length > 0;
}

function getRequestHeader(requestData, headerName) {
	if (!requestData || typeof requestData != "object" || !requestData.headers) {
		return "";
	}
	let headers = requestData.headers;
	let target = headerName.toLowerCase();
	if (typeof headers.get == "function") {
		let value = headers.get(headerName) || headers.get(target);
		return typeof value == "string" ? value.trim() : "";
	}
	for (let key of Object.keys(headers)) {
		if (key.toLowerCase() === target) {
			let value = headers[key];
			if (Array.isArray(value)) {
				value = value[0];
			}
			return typeof value == "string" ? value.trim() : "";
		}
	}
	return "";
}

function isLoopbackHost(host) {
	if (typeof host != "string" || !host) {
		return false;
	}
	let match = LOOPBACK_HOST_RE.exec(host.trim());
	if (!match) {
		return false;
	}
	if (match[1] !== undefined) {
		let port = Number(match[1]);
		if (!Number.isInteger(port) || port < 1 || port > 65535) {
			return false;
		}
	}
	return true;
}

function isJsonContentType(contentType) {
	if (typeof contentType != "string" || !contentType) {
		return false;
	}
	let mediaType = contentType.split(";")[0].trim().toLowerCase();
	return mediaType === "application/json";
}

async function guardRequest(requestData, sendResponseCallback, options) {
	let requireJson = Boolean(options && options.requireJson);
	let origin = getRequestHeader(requestData, "origin");
	let referer = getRequestHeader(requestData, "referer");
	if (origin || referer) {
		respondJSON(sendResponseCallback, 403, { error: "Cross-origin requests are not allowed" });
		return false;
	}

	let host = getRequestHeader(requestData, "host");
	if (!isLoopbackHost(host)) {
		respondJSON(sendResponseCallback, 403, { error: "Forbidden host" });
		return false;
	}

	let method = requestData && typeof requestData.method == "string"
		? requestData.method.trim().toUpperCase()
		: "";
	let contentType = getRequestHeader(requestData, "content-type");
	if (requireJson || method === "POST" || contentType) {
		if (!isJsonContentType(contentType)) {
			respondJSON(sendResponseCallback, 415, { error: "Unsupported Media Type" });
			return false;
		}
	}

	let providedToken = getRequestHeader(requestData, PLUGIN_AUTH_HEADER);
	let expectedToken = await readPluginAuthToken();
	if (!expectedToken) {
		try {
			expectedToken = await ensurePluginAuthToken();
		}
		catch (_e) {
			expectedToken = "";
		}
	}
	if (!expectedToken || !constantTimeEqual(providedToken, expectedToken)) {
		respondJSON(sendResponseCallback, 401, { error: "Unauthorized" });
		return false;
	}

	return true;
}

async function mapWithConcurrency(list, concurrency, mapper) {
	if (!Array.isArray(list) || !list.length) {
		return [];
	}
	let limit = Math.max(1, Math.min(concurrency || LOOKUP_CONCURRENCY, list.length));
	let results = new Array(list.length);
	let nextIndex = 0;

	async function worker() {
		while (true) {
			let index = nextIndex++;
			if (index >= list.length) {
				return;
			}
			results[index] = await mapper(list[index], index);
		}
	}

	let workers = [];
	for (let i = 0; i < limit; i++) {
		workers.push(worker());
	}
	await Promise.all(workers);
	return results;
}

async function getItemByLibraryAndKey(libraryID, key) {
	if (Zotero.Items.getByLibraryAndKeyAsync) {
		return await Zotero.Items.getByLibraryAndKeyAsync(libraryID, key);
	}
	if (Zotero.Items.getByLibraryAndKey) {
		let item = Zotero.Items.getByLibraryAndKey(libraryID, key);
		if (item && Zotero.Items.getAsync) {
			return Zotero.Items.getAsync(item.id);
		}
		return item;
	}
	throw new Error("Zotero.Items.getByLibraryAndKeyAsync indisponível");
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

async function getItemsByIDs(itemIDs) {
	let uniqueIDs = [];
	let seen = new Set();
	for (let id of itemIDs) {
		if (id && !seen.has(id)) {
			seen.add(id);
			uniqueIDs.push(id);
		}
	}
	let byID = new Map();
	if (!uniqueIDs.length) {
		return byID;
	}
	if (Zotero.Items.getAsync) {
		try {
			let loaded = await Zotero.Items.getAsync(uniqueIDs);
			if (Array.isArray(loaded)) {
				for (let item of loaded) {
					if (item && item.id !== undefined && item.id !== null) {
						byID.set(item.id, item);
					}
				}
				return byID;
			}
		}
		catch (_e) {
			// Fall back to individual lookups if batch getAsync(ids) is unsupported.
		}
	}
	let loaded = await mapWithConcurrency(uniqueIDs, LOOKUP_CONCURRENCY, id => getItemByID(id));
	for (let i = 0; i < uniqueIDs.length; i++) {
		let item = loaded[i];
		if (item) {
			byID.set(item.id !== undefined && item.id !== null ? item.id : uniqueIDs[i], item);
		}
	}
	return byID;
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
	if (postData.data !== undefined && postData.data !== null) {
		if (typeof postData.data == "string") {
			return postData.data ? JSON.parse(postData.data) : {};
		}
		if (typeof postData.data == "object") {
			return postData.data;
		}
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

function prepareFallbackParent(item) {
	let title = fallbackParentTitleFromAttachment(item);
	if (!title) {
		return null;
	}
	let parentItem = new Zotero.Item("document");
	parentItem.libraryID = item.libraryID;
	parentItem.setField("title", title);
	let collections = typeof item.getCollections == "function" ? (item.getCollections() || []) : [];
	for (let collectionID of collections) {
		parentItem.addToCollection(collectionID);
	}
	return parentItem;
}

async function saveFallbackParentPair(parentItem, item, useSave) {
	if (useSave) {
		await parentItem.save();
		item.parentID = parentItem.id;
		await item.save();
	}
	else {
		await parentItem.saveTx();
		item.parentID = parentItem.id;
		await item.saveTx();
	}
}

async function createFallbackParent(item) {
	let parentItem = prepareFallbackParent(item);
	if (!parentItem) {
		return null;
	}
	let canUseTransaction = Boolean(
		Zotero.DB
		&& typeof Zotero.DB.executeTransaction == "function"
		&& typeof parentItem.save == "function"
		&& typeof item.save == "function"
	);
	if (canUseTransaction) {
		await Zotero.DB.executeTransaction(async () => {
			await saveFallbackParentPair(parentItem, item, true);
		});
	}
	else {
		await saveFallbackParentPair(parentItem, item, false);
	}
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
	if (!attachments || !attachments.length) {
		return [];
	}
	let refreshedItems = await mapWithConcurrency(
		attachments,
		LOOKUP_CONCURRENCY,
		item => getItemByLibraryAndKey(libraryID, item.key)
	);

	let recognizedParentIDs = [];
	let fallbackCandidates = [];
	for (let i = 0; i < attachments.length; i++) {
		let latest = refreshedItems[i];
		if (!latest) {
			continue;
		}
		if (!latest.isTopLevelItem() || !latest.isAttachment()) {
			let parentID = latest.parentItemID || latest.parentID;
			if (parentID) {
				recognizedParentIDs.push(parentID);
			}
			continue;
		}
		let parentItem = prepareFallbackParent(latest);
		if (parentItem) {
			fallbackCandidates.push({ index: i, latest, parentItem });
		}
	}

	let recognizedParentsByID = await getItemsByIDs(recognizedParentIDs);

	let fallbackParentsByIndex = new Map();
	if (fallbackCandidates.length) {
		let canUseTransaction = Boolean(
			Zotero.DB
			&& typeof Zotero.DB.executeTransaction == "function"
			&& fallbackCandidates.every(
				candidate => typeof candidate.parentItem.save == "function" && typeof candidate.latest.save == "function"
			)
		);
		if (canUseTransaction) {
			await Zotero.DB.executeTransaction(async () => {
				for (let candidate of fallbackCandidates) {
					await saveFallbackParentPair(candidate.parentItem, candidate.latest, true);
				}
			});
		}
		else {
			for (let candidate of fallbackCandidates) {
				await saveFallbackParentPair(candidate.parentItem, candidate.latest, false);
			}
		}
		for (let candidate of fallbackCandidates) {
			fallbackParentsByIndex.set(candidate.index, candidate.parentItem);
		}
	}

	let createdParents = [];
	let parentItemsToReveal = [];
	let seenParentKeys = new Set();
	function recordParentForReveal(parentItem) {
		let dedupKey = parentItem.id !== undefined && parentItem.id !== null
			? "id:" + parentItem.id
			: (parentItem.key ? "key:" + parentItem.key : null);
		if (dedupKey && seenParentKeys.has(dedupKey)) {
			return;
		}
		if (dedupKey) {
			seenParentKeys.add(dedupKey);
		}
		parentItemsToReveal.push(parentItem);
	}

	for (let i = 0; i < attachments.length; i++) {
		let item = attachments[i];
		let latest = refreshedItems[i];
		if (!latest) {
			continue;
		}
		if (fallbackParentsByIndex.has(i)) {
			let parentItem = fallbackParentsByIndex.get(i);
			createdParents.push({
				attachmentKey: item.key,
				parentKey: parentItem.key,
				parentTitle: parentItem.getField("title"),
				source: "fallback",
			});
			recordParentForReveal(parentItem);
			continue;
		}
		if (!latest.isTopLevelItem() || !latest.isAttachment()) {
			let parentID = latest.parentItemID || latest.parentID;
			let parentItem = parentID ? recognizedParentsByID.get(parentID) : null;
			if (parentItem) {
				createdParents.push({
					attachmentKey: item.key,
					parentKey: parentItem.key,
					parentTitle: parentItem.getField("title"),
					source: "recognized",
				});
				recordParentForReveal(parentItem);
			}
		}
	}

	if (parentItemsToReveal.length) {
		await revealItems(parentItemsToReveal);
	}
	return createdParents;
}

async function importAttachment(payload) {
	let libraryID = payload.libraryID || Zotero.Libraries.userLibraryID;
	let filePath = payload.filePath;
	let parentKey = payload.parentKey || "";
	let collectionKey = payload.collectionKey || "";
	let title = payload.title;
	let autoRecognize = payload.autoRecognize !== false;
	if (!filePath) {
		throw new Error("filePath é obrigatório");
	}
	let allowedStagingDir = getAllowedImportStagingDir();
	if (allowedStagingDir && !isPathInsideDir(filePath, allowedStagingDir)) {
		let err = new Error("filePath fora do diretório de staging permitido");
		err.status = 403;
		throw err;
	}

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
		init: function (requestData, sendResponseCallback) {
			(async () => {
				try {
					if (!(await guardRequest(requestData, sendResponseCallback, { requireJson: false }))) {
						return;
					}
					respondJSON(sendResponseCallback, 200, { ok: true, plugin: "zotero-sync-recognizer" });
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

	var RecognizeEndpoint = Zotero.Server.Endpoints[recognizePath] = function () {};
	RecognizeEndpoint.prototype = {
		supportedMethods: ["POST"],
		supportedDataTypes: ["application/json"],
		init: function (postData, sendResponseCallback) {
			(async () => {
				try {
					if (!(await guardRequest(postData, sendResponseCallback, { requireJson: true }))) {
						return;
					}
					let payload = parsePayload(postData);
					let libraryID = payload.libraryID || Zotero.Libraries.userLibraryID;
					let autoRecognize = payload.autoRecognize !== false;
					let itemKeys = Array.isArray(payload.itemKeys) ? payload.itemKeys : [];
					let items = [];
					let skipped = [];

					let resolvedItems = await mapWithConcurrency(
						itemKeys,
						LOOKUP_CONCURRENCY,
						key => getItemByLibraryAndKey(libraryID, key)
					);
					for (let i = 0; i < itemKeys.length; i++) {
						let key = itemKeys[i];
						let item = resolvedItems[i];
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
					respondJSON(sendResponseCallback, e && e.status ? e.status : 500, {
						error: e && e.message ? e.message : String(e),
					});
				}
			})();
		}
	};

	var ImportEndpoint = Zotero.Server.Endpoints[importPath] = function () {};
	ImportEndpoint.prototype = {
		supportedMethods: ["POST"],
		supportedDataTypes: ["application/json"],
		init: function (postData, sendResponseCallback) {
			(async () => {
				try {
					if (!(await guardRequest(postData, sendResponseCallback, { requireJson: true }))) {
						return;
					}
					let payload = parsePayload(postData);
					let result = await importAttachment(payload);
					respondJSON(sendResponseCallback, 200, result);
				}
				catch (e) {
					Zotero.logError(e);
					respondJSON(sendResponseCallback, e && e.status ? e.status : 500, {
						error: e && e.message ? e.message : String(e),
					});
				}
			})();
		}
	};

	var DiscardEndpoint = Zotero.Server.Endpoints[discardPath] = function () {};
	DiscardEndpoint.prototype = {
		supportedMethods: ["POST"],
		supportedDataTypes: ["application/json"],
		init: function (postData, sendResponseCallback) {
			(async () => {
				try {
					if (!(await guardRequest(postData, sendResponseCallback, { requireJson: true }))) {
						return;
					}
					let result = await discardStandaloneAttachment(parsePayload(postData));
					respondJSON(sendResponseCallback, 200, result);
				}
				catch (e) {
					Zotero.logError(e);
					respondJSON(sendResponseCallback, e && e.status ? e.status : 500, {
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
	ensurePluginAuthToken().catch(e => {
		Zotero.logError(e);
	});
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
