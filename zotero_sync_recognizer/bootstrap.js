var ENDPOINTS = [];
var STATUS_MENU_ID = "zotero-sync-recognizer-status-menuitem";
var STATUS_WINDOWS = new Map();
var STATUS_WINDOW_NAME = "zotero-sync-recognizer-status";
var STATUS_POLL_INTERVAL_MS = 2000;
var STATUS_IDLE_POLL_INTERVAL_MS = 15000;
var STATUS_STALE_THRESHOLD_MS = 15 * 60 * 1000;
var STATUS_REFRESH_LABEL = "Refresh";
var STATUS_REFRESH_BUSY_LABEL = "Refreshing...";
var LANGUAGE_PREF_KEY = "extensions.zotero-sync-recognizer.language";
var DEFAULT_LOCALE = "en";
var SUPPORTED_LOCALES = ["en", "pt-BR"];
var PLUGIN_ROOT_URI = "";
var LOCALE_CATALOGS = {
	"en": {
		"alert.last_error": "Last error: {error}",
		"alert.last_error_helper": "Open the daily log to see details of this failure.",
		"alert.last_error_stale_helper": "Sync has not updated for more than 15 minutes. Open the daily log to investigate.",
		"alert.stale_helper": "Open the daily log to check whether sync was interrupted.",
		"alert.stale_title": "No updates for more than 15 minutes.",
		"alert.unavailable_helper": "Open the daily log to check whether the synchronizer is running.",
		"alert.unavailable_title": "The local status file has not been created by the synchronizer yet.",
		"btn.close": "Close",
		"btn.dismiss_alert": "Dismiss notice",
		"btn.open_log": "Open log",
		"btn.refresh": "Refresh",
		"btn.refresh_busy": "Refreshing...",
		"btn.review_duplicates": "Review duplicates",
		"btn.review_no_ocr": "Review no-OCR",
		"btn.review_titles": "Review titles",
		"lang.toggle_aria": "PT-BR: Switch language to Portuguese (Brazil)",
		"lang.toggle_label": "PT-BR",
		"menu.status": "Zotero Sync Status",
		"metric.added": "Added",
		"metric.drive_delete_blocked": "Blocked deletes",
		"metric.drive_deleted_trashed": "Moved to trash",
		"metric.duplicate_blocks": "Duplicate blocks",
		"metric.duplicate_groups": "Duplicate groups",
		"metric.duplicate_review": "Reviews",
		"metric.errors": "Errors",
		"metric.existing": "Existing",
		"metric.no_ocr": "No OCR",
		"metric.pending": "Pending",
		"metric.pending_imports": "Queue",
		"metric.title_review": "Title reviews",
		"notice.log_unavailable_helper": "The log file and logs folder do not exist on this computer yet.",
		"notice.log_unavailable_title": "Daily log unavailable.",
		"notice.review_duplicates_not_found": "No items found for duplicate review.",
		"notice.review_duplicates_purpose": "duplicate review",
		"notice.review_duplicates_unavailable": "Could not open duplicate review in Zotero.",
		"notice.review_no_ocr_not_found": "No items found for no-OCR PDF review.",
		"notice.review_no_ocr_purpose": "no-OCR PDF review",
		"notice.review_no_ocr_unavailable": "Could not open no-OCR PDF review in Zotero.",
		"notice.review_not_found_helper": "No item in the local library currently has the tag '{tag}'.",
		"notice.review_selected_many": "{count} items selected in Zotero for {purpose}.",
		"notice.review_selected_one": "1 item selected in Zotero for {purpose}.",
		"notice.review_titles_not_found": "No items found for title review.",
		"notice.review_titles_purpose": "title review",
		"notice.review_titles_unavailable": "Could not open title review in Zotero.",
		"notice.review_unavailable_helper": "The main Zotero window is currently unavailable. Try again with the library open.",
		"progress.attachments_downloaded": "Attachments downloaded",
		"progress.bibliographic_cleanup": "Cleaning bibliographic duplicates...",
		"progress.default_label": "Items processed",
		"progress.determinate": "{label}: {completed} of {total} ({percent}%)",
		"progress.materialize_zotero_to_drive": "Checking missing attachments on Drive...",
		"progress.no_pdfs": "No PDFs currently processing.",
		"progress.ocr_audit": "Checking PDFs without OCR...",
		"progress.ocr_shortcuts": "Updating OCR shortcuts on Drive...",
		"progress.pdfs": "PDFs processed: {processed} of {total} ({percent}%)",
		"progress.pdfs_processed": "PDFs processed",
		"progress.preparing": "Preparing files for synchronization...",
		"progress.prune_collections": "Cleaning superseded collections...",
		"progress.reconcile_collections": "Reconciling collections with Drive...",
		"progress.running_fallback": "Synchronization in progress...",
		"progress.stale_review_tags": "Cleaning stale review tags...",
		"progress.unavailable": "Open the log if the synchronizer is not running.",
		"progress.web_cache": "Updating web reading cache...",
		"readonly.note": "This window is read-only and never starts a synchronization.",
		"snapshot.error_invalid": "The local status file contains invalid or incomplete data.",
		"snapshot.error_missing": "The local status file has not been created by the synchronizer yet.",
		"snapshot.error_not_found": "Could not locate the local status file.",
		"snapshot.error_unreadable": "Could not read the local status file.",
		"stage.bibliographic_cleanup": "Cleaning bibliographic duplicates",
		"stage.collect_attachments_failed": "Failed to collect Zotero attachments",
		"stage.collect_bibliographic_failed": "Failed to collect bibliographic items",
		"stage.completed": "Synchronization finished",
		"stage.downloading_attachment_progress": "Downloading attachment {current} of {total}",
		"stage.failed": "Synchronization failed",
		"stage.materialize_zotero_to_drive": "Syncing attachments from Zotero to Drive",
		"stage.ocr_audit": "Checking PDFs without OCR",
		"stage.ocr_shortcuts": "Updating OCR shortcuts on Drive",
		"stage.preflight_unavailable": "Prerequisites unavailable",
		"stage.preparing": "Preparing synchronization",
		"stage.probe_read_failed": "Failed to read target folder/mount content",
		"stage.process_folder_failed": "Failed to process folder files",
		"stage.processing_pdf_progress": "Processing PDF {current} of {total}",
		"stage.processing_pdfs": "Processing PDFs",
		"stage.prune_collections": "Cleaning superseded collections",
		"stage.reconcile_collections": "Reconciling collections with Drive",
		"stage.stale_review_tags": "Cleaning stale review tags",
		"stage.target_unavailable": "Target folder unavailable",
		"stage.unavailable": "The synchronizer has not published a local status yet.",
		"stage.unexpected_error": "Unexpected synchronization error",
		"stage.waiting": "Waiting for the next update.",
		"stage.web_cache": "Updating web reading cache",
		"stage.zotero_connect_failed": "Failed to connect to Zotero API",
		"status.completed": "Last synchronization completed",
		"status.completed_warnings": "Synchronization completed with warnings",
		"status.failed": "Synchronization interrupted",
		"status.refreshed": "Status refreshed.",
		"status.running": "Synchronization in progress",
		"status.stale": "Synchronization possibly interrupted",
		"status.unavailable": "Status unavailable",
		"updated.label": "Updated: {timestamp}",
		"updated.none": "No completed run recorded.",
		"warning.drive_delete_blocked_many": "{count} Drive deletions were blocked by the safety cap; the PDFs were neither moved to trash nor re-downloaded. Open the daily log or run 'python3 zotero_sync_webdav.py sync --confirm-bulk-drive-delete' to confirm.",
		"warning.drive_delete_blocked_one": "1 Drive deletion was blocked by the safety cap; the PDF was neither moved to trash nor re-downloaded. Open the daily log or run 'python3 zotero_sync_webdav.py sync --confirm-bulk-drive-delete' to confirm.",
		"warning.drive_deleted_trashed_many": "{count} items deleted on Drive were moved to Zotero Trash and remain recoverable there.",
		"warning.drive_deleted_trashed_one": "1 item deleted on Drive was moved to Zotero Trash and remains recoverable there.",
		"warning.drive_deleted_trashed_title": "Items moved to Zotero Trash",
		"warning.dup_blocks_many": "{count} copy-variant uploads were blocked as possible duplicates. Click 'Open log' to see the filenames in the daily log.",
		"warning.dup_blocks_one": "1 copy-variant upload was blocked as a possible duplicate. Click 'Open log' to see the filename in the daily log.",
		"warning.dup_groups_many": "{count} duplicate bibliographic groups detected. Open the daily log or review duplicates in Zotero.",
		"warning.dup_groups_one": "1 duplicate bibliographic group detected. Open the daily log or review duplicates in Zotero.",
		"warning.dup_review_blocks_many": " ({count} blocks)",
		"warning.dup_review_blocks_one": " (1 block)",
		"warning.dup_review_many": "{count} items need duplicate review{blocks}. Click 'Review duplicates' to select these items in Zotero.",
		"warning.dup_review_one": "1 item needs duplicate review{blocks}. Click 'Review duplicates' to select these items in Zotero.",
		"warning.errors_many": "{count} errors recorded during execution. Open the daily log to see details.",
		"warning.errors_one": "1 error recorded during execution. Open the daily log to see details.",
		"warning.no_ocr_many": "{count} PDFs without searchable text (no OCR). Click 'Review no-OCR' to select these items in Zotero.",
		"warning.no_ocr_one": "1 PDF without searchable text (no OCR). Click 'Review no-OCR' to select these items in Zotero.",
		"warning.no_ocr_shortcuts_many": "{count} shortcuts available in Drive's 'OCR' folder.",
		"warning.no_ocr_shortcuts_one": "1 shortcut available in Drive's 'OCR' folder.",
		"warning.pending_imports_many": "{count} PDFs remain queued and will be imported automatically while Zotero is open.",
		"warning.pending_imports_one": "1 PDF remains queued and will be imported automatically while Zotero is open.",
		"warning.pending_many": "{count} items remain pending for the next cycle or daily log review.",
		"warning.pending_one": "1 item remains pending for the next cycle or daily log review.",
		"warning.title": "Attention after synchronization",
		"warning.title_review_many": "{count} items need title review. Click 'Review titles' to select these items in Zotero.",
		"warning.title_review_one": "1 item needs title review. Click 'Review titles' to select these items in Zotero.",
		"window.title": "Zotero Sync Status",
	},
	"pt-BR": {
		"alert.last_error": "Último erro: {error}",
		"alert.last_error_helper": "Abra o log diário para ver os detalhes desta falha.",
		"alert.last_error_stale_helper": "A sincronização não atualiza há mais de 15 minutos. Abra o log diário para investigar.",
		"alert.stale_helper": "Abra o log diário para verificar se a sincronização foi interrompida.",
		"alert.stale_title": "Sem atualização há mais de 15 minutos.",
		"alert.unavailable_helper": "Abra o log diário para verificar se o sincronizador está em execução.",
		"alert.unavailable_title": "O arquivo de status local ainda não foi criado pelo sincronizador.",
		"btn.close": "Fechar",
		"btn.dismiss_alert": "Dispensar aviso",
		"btn.open_log": "Abrir log",
		"btn.refresh": "Atualizar",
		"btn.refresh_busy": "Atualizando...",
		"btn.review_duplicates": "Revisar duplicatas",
		"btn.review_no_ocr": "Revisar sem OCR",
		"btn.review_titles": "Revisar títulos",
		"lang.toggle_aria": "EN: Mudar idioma para inglês (English)",
		"lang.toggle_label": "EN",
		"menu.status": "Status da sincronização Zotero",
		"metric.added": "Adicionados",
		"metric.drive_delete_blocked": "Exclusões bloqueadas",
		"metric.drive_deleted_trashed": "Movidos p/ lixeira",
		"metric.duplicate_blocks": "Bloqueios de duplicata",
		"metric.duplicate_groups": "Grupos duplicados",
		"metric.duplicate_review": "Revisões",
		"metric.errors": "Erros",
		"metric.existing": "Existentes",
		"metric.no_ocr": "Sem OCR",
		"metric.pending": "Pendências",
		"metric.pending_imports": "Fila",
		"metric.title_review": "Revisões de título",
		"notice.log_unavailable_helper": "O arquivo de log e a pasta de logs ainda não existem neste computador.",
		"notice.log_unavailable_title": "Log diário indisponível.",
		"notice.review_duplicates_not_found": "Nenhum item encontrado para revisão de duplicatas.",
		"notice.review_duplicates_purpose": "revisão de duplicatas",
		"notice.review_duplicates_unavailable": "Não foi possível abrir a revisão de duplicatas no Zotero.",
		"notice.review_no_ocr_not_found": "Nenhum item encontrado para revisão de PDFs sem OCR.",
		"notice.review_no_ocr_purpose": "revisão de PDFs sem OCR",
		"notice.review_no_ocr_unavailable": "Não foi possível abrir a revisão de PDFs sem OCR no Zotero.",
		"notice.review_not_found_helper": "Nenhum item na biblioteca local possui a tag '{tag}' no momento.",
		"notice.review_selected_many": "{count} itens selecionados no Zotero para {purpose}.",
		"notice.review_selected_one": "1 item selecionado no Zotero para {purpose}.",
		"notice.review_titles_not_found": "Nenhum item encontrado para revisão de títulos.",
		"notice.review_titles_purpose": "revisão de títulos",
		"notice.review_titles_unavailable": "Não foi possível abrir a revisão de títulos no Zotero.",
		"notice.review_unavailable_helper": "A janela principal do Zotero não está disponível no momento. Tente novamente com a biblioteca aberta.",
		"progress.attachments_downloaded": "Anexos baixados",
		"progress.bibliographic_cleanup": "Limpando duplicatas bibliográficas...",
		"progress.default_label": "Itens processados",
		"progress.determinate": "{label}: {completed} de {total} ({percent}%)",
		"progress.materialize_zotero_to_drive": "Verificando anexos ausentes no Drive...",
		"progress.no_pdfs": "Nenhum PDF em processamento.",
		"progress.ocr_audit": "Verificando PDFs sem OCR...",
		"progress.ocr_shortcuts": "Atualizando atalhos OCR no Drive...",
		"progress.pdfs": "PDFs processados: {processed} de {total} ({percent}%)",
		"progress.pdfs_processed": "PDFs processados",
		"progress.preparing": "Preparando arquivos para sincronização...",
		"progress.prune_collections": "Limpando coleções substituídas...",
		"progress.reconcile_collections": "Reconciliando coleções com o Drive...",
		"progress.running_fallback": "Sincronização em andamento...",
		"progress.stale_review_tags": "Limpando tags de revisão antigas...",
		"progress.unavailable": "Abra o log se o sincronizador não estiver em execução.",
		"progress.web_cache": "Atualizando cache de leitura web...",
		"readonly.note": "Esta janela é somente leitura e nunca inicia uma sincronização.",
		"snapshot.error_invalid": "O arquivo de status local contém dados inválidos ou incompletos.",
		"snapshot.error_missing": "O arquivo de status local ainda não foi criado pelo sincronizador.",
		"snapshot.error_not_found": "Não foi possível localizar o arquivo de status local.",
		"snapshot.error_unreadable": "Não foi possível ler o arquivo de status local.",
		"stage.bibliographic_cleanup": "Limpando duplicatas bibliográficas",
		"stage.collect_attachments_failed": "Falha ao coletar anexos do Zotero",
		"stage.collect_bibliographic_failed": "Falha ao coletar itens bibliográficos",
		"stage.completed": "Sincronização concluída",
		"stage.downloading_attachment_progress": "Baixando anexo {current} de {total}",
		"stage.failed": "Falha na sincronização",
		"stage.materialize_zotero_to_drive": "Sincronizando anexos do Zotero para o Drive",
		"stage.ocr_audit": "Verificando PDFs sem OCR",
		"stage.ocr_shortcuts": "Atualizando atalhos OCR no Drive",
		"stage.preflight_unavailable": "Pré-requisitos indisponíveis",
		"stage.preparing": "Preparando sincronização",
		"stage.probe_read_failed": "Falha ao ler o conteúdo da pasta alvo/montagem",
		"stage.process_folder_failed": "Falha ao processar arquivos da pasta",
		"stage.processing_pdf_progress": "Processando PDF {current} de {total}",
		"stage.processing_pdfs": "Processando PDFs",
		"stage.prune_collections": "Limpando coleções substituídas",
		"stage.reconcile_collections": "Reconciliando coleções com o Drive",
		"stage.stale_review_tags": "Limpando tags de revisão antigas",
		"stage.target_unavailable": "Pasta alvo indisponível",
		"stage.unavailable": "O sincronizador ainda não publicou um status local.",
		"stage.unexpected_error": "Erro inesperado na sincronização",
		"stage.waiting": "Aguardando próxima atualização.",
		"stage.web_cache": "Atualizando cache de leitura web",
		"stage.zotero_connect_failed": "Falha ao conectar à Zotero API",
		"status.completed": "Última sincronização concluída",
		"status.completed_warnings": "Sincronização concluída com avisos",
		"status.failed": "Sincronização interrompida",
		"status.refreshed": "Status atualizado.",
		"status.running": "Sincronização em andamento",
		"status.stale": "Sincronização possivelmente interrompida",
		"status.unavailable": "Status indisponível",
		"updated.label": "Atualizado: {timestamp}",
		"updated.none": "Sem execução concluída registrada.",
		"warning.drive_delete_blocked_many": "{count} exclusões do Drive foram bloqueadas pela trava de segurança; os PDFs não foram movidos para a lixeira nem baixados novamente. Abra o log diário ou rode 'python3 zotero_sync_webdav.py sync --confirm-bulk-drive-delete' para confirmar.",
		"warning.drive_delete_blocked_one": "1 exclusão do Drive foi bloqueada pela trava de segurança; o PDF não foi movido para a lixeira nem baixado novamente. Abra o log diário ou rode 'python3 zotero_sync_webdav.py sync --confirm-bulk-drive-delete' para confirmar.",
		"warning.drive_deleted_trashed_many": "{count} itens excluídos no Drive foram movidos para a Lixeira do Zotero e continuam recuperáveis por lá.",
		"warning.drive_deleted_trashed_one": "1 item excluído no Drive foi movido para a Lixeira do Zotero e continua recuperável por lá.",
		"warning.drive_deleted_trashed_title": "Itens movidos para a Lixeira do Zotero",
		"warning.dup_blocks_many": "{count} envios de cópia foram bloqueados como possíveis duplicatas. Clique em 'Abrir log' para ver os nomes dos arquivos no log diário.",
		"warning.dup_blocks_one": "1 envio de cópia foi bloqueado como possível duplicata. Clique em 'Abrir log' para ver o nome do arquivo no log diário.",
		"warning.dup_groups_many": "{count} grupos bibliográficos duplicados detectados. Abra o log diário ou revise duplicatas no Zotero.",
		"warning.dup_groups_one": "1 grupo bibliográfico duplicado detectado. Abra o log diário ou revise duplicatas no Zotero.",
		"warning.dup_review_blocks_many": " ({count} bloqueios)",
		"warning.dup_review_blocks_one": " (1 bloqueio)",
		"warning.dup_review_many": "{count} itens precisam de revisão de duplicata{blocks}. Clique em 'Revisar duplicatas' para selecionar esses itens no Zotero.",
		"warning.dup_review_one": "1 item precisa de revisão de duplicata{blocks}. Clique em 'Revisar duplicatas' para selecionar esses itens no Zotero.",
		"warning.errors_many": "{count} erros registrados durante a execução. Abra o log diário para ver os detalhes.",
		"warning.errors_one": "1 erro registrado durante a execução. Abra o log diário para ver os detalhes.",
		"warning.no_ocr_many": "{count} PDFs sem texto pesquisável (sem OCR). Clique em 'Revisar sem OCR' para selecionar esses itens no Zotero.",
		"warning.no_ocr_one": "1 PDF sem texto pesquisável (sem OCR). Clique em 'Revisar sem OCR' para selecionar esses itens no Zotero.",
		"warning.no_ocr_shortcuts_many": "{count} atalhos disponíveis na pasta 'OCR' do Drive.",
		"warning.no_ocr_shortcuts_one": "1 atalho disponível na pasta 'OCR' do Drive.",
		"warning.pending_imports_many": "{count} PDFs seguem na fila e serão importados automaticamente com o Zotero aberto.",
		"warning.pending_imports_one": "1 PDF segue na fila e será importado automaticamente com o Zotero aberto.",
		"warning.pending_many": "{count} itens continuam pendentes para o próximo ciclo ou consulta no log diário.",
		"warning.pending_one": "1 item continua pendente para o próximo ciclo ou consulta no log diário.",
		"warning.title": "Atenção após a sincronização",
		"warning.title_review_many": "{count} itens precisam de revisão de título. Clique em 'Revisar títulos' para selecionar esses itens no Zotero.",
		"warning.title_review_one": "1 item precisa de revisão de título. Clique em 'Revisar títulos' para selecionar esses itens no Zotero.",
		"window.title": "Status da sincronização Zotero",
	},
};
var STATUS_SNAPSHOT_REL_PATH = "/.cache/zotero_sync_webdav/sync_status.json";
var STATUS_LOG_DIR_REL_PATH = "/.cache/zotero_sync_webdav/logs";
var STATUS_TODAY_LOG_REL_PATH = "/.cache/zotero_sync_webdav/logs/zotero_sync_today.log";
var STATUS_STYLE_ID = "zotero-sync-status-style";
var STATUS_TITLE_ID = "zotero-sync-status-title";
var STATUS_PROGRESS_LABEL_ID = "zotero-sync-progress-label";
var REVIEW_DUPLICATE_TAG = "zotero-sync: revisar duplicata";
var REVIEW_TITLE_TAG = "zotero-sync: revisar titulo";
var NO_OCR_TAG = "zotero-sync: sem ocr";
var ATTENTION_METRIC_KEYS = [
	"pending",
	"pendingImports",
	"errors",
	"duplicateBlocks",
	"duplicateReview",
	"duplicateGroups",
	"titleReview",
	"driveDeleteBlocked",
	"noOcr",
];
var VISUALLY_HIDDEN_STYLE = "position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); clip-path: inset(50%); white-space: nowrap; border: 0;";
var PLUGIN_AUTH_HEADER = "x-zotero-sync-token";
var PLUGIN_AUTH_TOKEN_REL_PATH = "/.config/zotero_sync_webdav/plugin_auth_token";
var IMPORT_STAGING_REL_PATH = "/.cache/zotero_sync_webdav/logs/desktop-import-staging";
var LOOPBACK_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$/i;
var LOOKUP_CONCURRENCY = 8;
var INSTITUTIONAL_HEADER_PREFIX_RE = /^(?:universidade\s+(?:federal|estadual|catolica|pontificia|metodista|regional|municipal|particular|livre|aberta|de|da|do|dos|das)\b|pontificia\s+universidade\b|university\s+(?:of|for)\b|faculdade\s+(?:de|da|do|dos|das|integrada|educacional|tecnologica)\b|centro\s+universitario\b|instituto\s+(?:federal|estadual|nacional|superior|tecnologico|universitario|de|da|do|dos|das)\b|programa\s+de\s+pos[\s-]+graduacao\b|colegiado\s+de\b|coordenacao\s+de\b|direcao\s+geral\b|reitoria\b|pro[\s-]+reitoria\b|departamento\s+de\b|ministerio\s+(?:da|de|do|dos|das)\b|secretaria\s+(?:estadual|municipal|nacional|especial|de|da|do|dos|das)\b|governo\s+(?:federal|estadual|municipal|da|de|do)\b|prefeitura\s+(?:municipal|de|da|do)\b|republica\s+federativa\s+do\s+brasil\b|conselho\s+(?:federal|regional|nacional|estadual|municipal)\s+de\b)/;
var NON_TITLE_HEADER_PREFIX_RE = /^(?:(?:docente|discente|discentes|professor(?:a)?|orientador(?:a)?|coordenador(?:a)?)\s*:|(?:todos\s+os\s+)?direitos\s+reservados\b|copyright\b)/;
var GENERIC_ORIGINAL_TITLE_RE = /^(?:pdf|untitled|sem\s+t[ií]tulo|documento?|document|arquivo|file|scan\d*|img\d*|image\d*|doc\d*|tmp\d*|download(?:\s*\(\d+\))?)$/i;

function log(msg) {
	Zotero.debug("Zotero Sync Recognizer: " + msg);
}

function normalizeLocale(value) {
	if (typeof value != "string") {
		return DEFAULT_LOCALE;
	}
	let cleaned = value.trim().toLowerCase().replace(/_/g, "-");
	if (cleaned === "pt" || cleaned === "pt-br") {
		return "pt-BR";
	}
	if (cleaned === "en" || cleaned.startsWith("en-")) {
		return "en";
	}
	return DEFAULT_LOCALE;
}

function getPreferredLocale() {
	if (typeof Zotero != "undefined" && Zotero && Zotero.Prefs && typeof Zotero.Prefs.get == "function") {
		try {
			let saved = Zotero.Prefs.get(LANGUAGE_PREF_KEY, true);
			if (typeof saved == "string" && saved.trim()) {
				return normalizeLocale(saved);
			}
		}
		catch (_e) {
			// Ignore preference lookup errors and fall back to English.
		}
	}
	return DEFAULT_LOCALE;
}

function updateAllStatusMenuLabels() {
	if (typeof Zotero == "undefined" || !Zotero || typeof Zotero.getMainWindows != "function") {
		return;
	}
	try {
		for (let win of Zotero.getMainWindows()) {
			let doc = win && win.document;
			let menuItem = doc && typeof doc.getElementById == "function"
				? doc.getElementById(STATUS_MENU_ID)
				: null;
			if (menuItem && typeof menuItem.setAttribute == "function") {
				menuItem.setAttribute("label", t("menu.status"));
			}
		}
	}
	catch (_e) {
		// Ignore menu update errors outside full Zotero chrome.
	}
}

function setPreferredLocale(locale) {
	let normalized = normalizeLocale(locale);
	if (typeof Zotero != "undefined" && Zotero && Zotero.Prefs && typeof Zotero.Prefs.set == "function") {
		try {
			Zotero.Prefs.set(LANGUAGE_PREF_KEY, normalized, true);
		}
		catch (_e) {
			// Ignore preference write errors when Zotero.Prefs is unavailable.
		}
	}
	LAST_FORMATTED_TIMESTAMP_KEY = null;
	LAST_FORMATTED_TIMESTAMP_VALUE = "";
	updateAllStatusMenuLabels();
	for (let statusState of STATUS_WINDOWS.values()) {
		if (statusState && statusState.window && !statusState.window.closed) {
			applyStatusWindowLocale(statusState);
			if (statusState.lastSnapshot) {
				renderStatusWindow(statusState, statusState.lastSnapshot, Date.now());
			}
		}
	}
	return normalized;
}

function t(key, params = null, locale = null) {
	let resolved = locale ? normalizeLocale(locale) : getPreferredLocale();
	let catalog = LOCALE_CATALOGS[resolved] || LOCALE_CATALOGS[DEFAULT_LOCALE];
	let fallback = LOCALE_CATALOGS[DEFAULT_LOCALE] || {};
	let template = Object.prototype.hasOwnProperty.call(catalog, key)
		? catalog[key]
		: (Object.prototype.hasOwnProperty.call(fallback, key) ? fallback[key] : key);
	if (!params || typeof params != "object") {
		return template;
	}
	return String(template).replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => (
		Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match
	));
}

async function readBundledJsonFile(url) {
	if (!url) {
		return null;
	}
	try {
		let raw = "";
		if (typeof Zotero != "undefined" && Zotero && Zotero.File && typeof Zotero.File.getContentsFromURL == "function") {
			raw = await Zotero.File.getContentsFromURL(url);
		}
		else if (typeof fetch == "function") {
			let response = await fetch(url);
			if (!response || !response.ok) {
				return null;
			}
			raw = await response.text();
		}
		else {
			return null;
		}
		let parsed = JSON.parse(raw);
		return parsed && typeof parsed == "object" && !Array.isArray(parsed) ? parsed : null;
	}
	catch (_e) {
		return null;
	}
}

async function loadBundledLocales(rootURI) {
	if (!rootURI || typeof rootURI != "string") {
		return;
	}
	PLUGIN_ROOT_URI = rootURI.endsWith("/") ? rootURI : rootURI + "/";
	let updated = false;
	for (let locale of SUPPORTED_LOCALES) {
		let loaded = await readBundledJsonFile(PLUGIN_ROOT_URI + "locales/" + locale + ".json");
		if (loaded) {
			LOCALE_CATALOGS[locale] = Object.assign({}, LOCALE_CATALOGS[locale], loaded);
			updated = true;
		}
	}
	if (updated) {
		updateAllStatusMenuLabels();
		for (let statusState of STATUS_WINDOWS.values()) {
			if (statusState && statusState.window && !statusState.window.closed) {
				applyStatusWindowLocale(statusState);
				if (statusState.lastSnapshot) {
					renderStatusWindow(statusState, statusState.lastSnapshot, Date.now());
				}
			}
		}
	}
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
	return home ? stripTrailingSeparators(home) + IMPORT_STAGING_REL_PATH : "";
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
		throw new Error("Cryptographic random generator unavailable");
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
		throw new Error("Authentication token path unavailable");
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

	throw new Error("File write API unavailable for token");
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
	let direct = headers[target];
	if (Array.isArray(direct)) {
		direct = direct[0];
	}
	if (typeof direct == "string" && direct.trim()) {
		return direct.trim();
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
	throw new Error("Zotero.Items.getByLibraryAndKeyAsync unavailable");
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
	throw new Error("Zotero.Items.getAsync unavailable");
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
	throw new Error("Zotero.Collections.getByLibraryAndKeyAsync unavailable");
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

function getFieldSafe(item, field) {
	if (!item || typeof item.getField != "function") {
		return "";
	}
	try {
		let value = item.getField(field);
		return typeof value == "string" ? value.trim() : String(value || "").trim();
	}
	catch (_e) {
		return "";
	}
}

function normalizeTitleForHeaderCheck(value) {
	return String(value || "")
		.normalize("NFD")
		.replace(/[\u0300-\u036f]/g, "")
		.toLowerCase()
		.replace(/\s+/g, " ")
		.trim();
}

function isInstitutionalHeaderTitle(title) {
	let normalized = normalizeTitleForHeaderCheck(title);
	if (!normalized) {
		return false;
	}
	if (NON_TITLE_HEADER_PREFIX_RE.test(normalized)) {
		return true;
	}
	if (normalized.includes(":") || normalized.includes("?") || normalized.includes("!")) {
		return false;
	}
	return INSTITUTIONAL_HEADER_PREFIX_RE.test(normalized);
}

function isMeaningfulOriginalTitle(title) {
	let cleaned = String(title || "").trim();
	if (cleaned.length < 4 || GENERIC_ORIGINAL_TITLE_RE.test(cleaned)) {
		return false;
	}
	if (!/[a-zA-Z\u00C0-\u024F]{3,}/.test(cleaned)) {
		return false;
	}
	return !isInstitutionalHeaderTitle(cleaned);
}

function hasStrongBibliographicMetadata(parentItem) {
	let catalog = getFieldSafe(parentItem, "libraryCatalog").toLowerCase();
	if (catalog && catalog !== "zotero") {
		return true;
	}
	let proofFields = [
		"DOI",
		"ISBN",
		"ISSN",
		"PMID",
		"PMCID",
		"url",
		"publicationTitle",
		"bookTitle",
		"proceedingsTitle",
		"publisher",
	];
	for (let field of proofFields) {
		if (getFieldSafe(parentItem, field)) {
			return true;
		}
	}
	return false;
}

function getItemTypeSafe(item) {
	if (!item) {
		return "";
	}
	if (item.itemType) {
		return String(item.itemType);
	}
	if (
		typeof Zotero != "undefined"
		&& Zotero
		&& Zotero.ItemTypes
		&& typeof Zotero.ItemTypes.getName == "function"
		&& item.itemTypeID
	) {
		try {
			return String(Zotero.ItemTypes.getName(item.itemTypeID) || "");
		}
		catch (_e) {
			return "";
		}
	}
	return "";
}

function isWeakFallbackParentForReRecognize(parentItem) {
	if (!parentItem) {
		return false;
	}
	if (getItemTypeSafe(parentItem) !== "document") {
		return false;
	}
	if (hasStrongBibliographicMetadata(parentItem)) {
		return false;
	}
	let creators = typeof parentItem.getCreators == "function" ? parentItem.getCreators() : [];
	if (Array.isArray(creators) && creators.length > 0) {
		return false;
	}
	if (getFieldSafe(parentItem, "date")) {
		return false;
	}
	let attachments = typeof parentItem.getAttachments == "function" ? parentItem.getAttachments() : [1];
	if (Array.isArray(attachments) && attachments.length !== 1) {
		return false;
	}
	let notes = typeof parentItem.getNotes == "function" ? parentItem.getNotes() : [];
	if (Array.isArray(notes) && notes.length > 0) {
		return false;
	}
	return true;
}

function isBetterRecognizedParent(newParent, oldParent) {
	if (!newParent || !oldParent || newParent.id === oldParent.id) {
		return false;
	}
	if (hasStrongBibliographicMetadata(newParent)) {
		return true;
	}
	let creators = typeof newParent.getCreators == "function" ? newParent.getCreators() : [];
	if (Array.isArray(creators) && creators.length > 0) {
		return true;
	}
	if (getFieldSafe(newParent, "date")) {
		return true;
	}
	let newType = getItemTypeSafe(newParent);
	if (newType && newType !== "document") {
		return true;
	}
	return false;
}

async function reRecognizeFallbackAttachments(libraryID, itemKeys, autoRecognize) {
	let processed = 0;
	let skipped = [];
	let createdParents = [];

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
		if (!item.isAttachment || !item.isAttachment()) {
			skipped.push({ key, reason: "not_attachment" });
			continue;
		}
		let oldParentID = item.parentItemID || item.parentID;
		if (!oldParentID) {
			skipped.push({ key, reason: "no_parent" });
			continue;
		}
		let oldParent = await Zotero.Items.getAsync(oldParentID);
		if (!isWeakFallbackParentForReRecognize(oldParent)) {
			skipped.push({ key, reason: "parent_not_fallback" });
			continue;
		}

		let oldCollections = typeof oldParent.getCollections == "function"
			? oldParent.getCollections().slice()
			: [];
		let oldTags = typeof oldParent.getTags == "function"
			? oldParent.getTags().slice()
			: [];

		item.parentID = false;
		item.parentItemID = null;
		await item.saveTx();

		let newParent = null;
		let latest = item;
		try {
			if (autoRecognize && Zotero.RecognizeDocument.canRecognize(item)) {
				processed++;
				await Zotero.RecognizeDocument.recognizeItems([item]);
			}
			latest = await Zotero.Items.getAsync(item.id) || item;
			let newParentID = latest.parentItemID || latest.parentID;
			newParent = newParentID ? await Zotero.Items.getAsync(newParentID) : null;
		}
		catch (err) {
			item.parentID = oldParent.id;
			item.parentItemID = oldParent.id;
			await item.saveTx();
			skipped.push({ key, reason: "recognize_error", error: String(err && err.message || err) });
			continue;
		}

		if (isBetterRecognizedParent(newParent, oldParent)) {
			let newTitle = getFieldSafe(newParent, "title");
			let keepReviewTag = isInstitutionalHeaderTitle(newTitle);
			if (typeof newParent.addToCollection == "function") {
				for (let cid of oldCollections) {
					newParent.addToCollection(cid);
				}
			}
			if (typeof newParent.addTag == "function") {
				for (let tagObj of oldTags) {
					let tagName = typeof tagObj == "string" ? tagObj : (tagObj && tagObj.tag);
					if (!tagName) {
						continue;
					}
					if (tagName === REVIEW_TITLE_TAG && !keepReviewTag) {
						continue;
					}
					let tagType = (tagObj && typeof tagObj == "object" && typeof tagObj.type == "number")
						? tagObj.type
						: undefined;
					if (tagType !== undefined) {
						newParent.addTag(tagName, tagType);
					}
					else {
						newParent.addTag(tagName);
					}
				}
			}
			await newParent.saveTx();
			oldParent.deleted = true;
			await oldParent.saveTx();
			createdParents.push({
				attachmentKey: latest.key,
				parentKey: newParent.key,
				parentTitle: newTitle,
				source: "rerecognized",
				replacedParentKey: oldParent.key,
			});
		}
		else {
			latest.parentID = oldParent.id;
			latest.parentItemID = oldParent.id;
			await latest.saveTx();
			if (newParent && newParent.id !== oldParent.id) {
				newParent.deleted = true;
				await newParent.saveTx();
			}
			skipped.push({ key, reason: "no_better_metadata" });
		}
	}

	return {
		requested: itemKeys.length,
		processed,
		fallbackParents: 0,
		skipped: skipped.length,
		details: skipped,
		createdParents,
	};
}

function captureOriginalAttachmentMeta(item) {
	if (!item || !item.key) {
		return null;
	}
	return {
		title: fallbackParentTitleFromAttachment(item),
		rawTitle: getFieldSafe(item, "title"),
		filename: item.attachmentFilename || "",
	};
}

function captureOriginalAttachmentMetaMap(items) {
	let byKey = new Map();
	if (!Array.isArray(items)) {
		return byKey;
	}
	for (let item of items) {
		let meta = captureOriginalAttachmentMeta(item);
		if (meta) {
			byKey.set(item.key, meta);
		}
	}
	return byKey;
}

function shouldRestoreOriginalTitle(parentItem, originalMeta) {
	if (!parentItem || !originalMeta || !isMeaningfulOriginalTitle(originalMeta.title)) {
		return false;
	}
	if (hasStrongBibliographicMetadata(parentItem)) {
		return false;
	}
	let recognizedTitle = getFieldSafe(parentItem, "title");
	if (!isInstitutionalHeaderTitle(recognizedTitle)) {
		return false;
	}
	return normalizeTitleForHeaderCheck(recognizedTitle) !== normalizeTitleForHeaderCheck(originalMeta.title);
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

async function saveItemPairs(pairs) {
	if (!pairs.length) {
		return;
	}
	let savePair = async (pair, useSave) => {
		if (pair.linkParent) {
			await saveFallbackParentPair(pair.primary, pair.secondary, useSave);
			return;
		}
		if (useSave) {
			await pair.primary.save();
			await pair.secondary.save();
		}
		else {
			await pair.primary.saveTx();
			await pair.secondary.saveTx();
		}
	};
	let canUseTransaction = Boolean(
		Zotero.DB
		&& typeof Zotero.DB.executeTransaction == "function"
		&& pairs.every(
			pair => typeof pair.primary.save == "function" && typeof pair.secondary.save == "function"
		)
	);
	if (canUseTransaction) {
		await Zotero.DB.executeTransaction(async () => {
			for (let pair of pairs) {
				await savePair(pair, true);
			}
		});
		return;
	}
	for (let pair of pairs) {
		await savePair(pair, false);
	}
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

async function postRecognizeFallback(libraryID, attachments, originalMetaByKey = null) {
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

	let restoredTitleCandidates = [];
	let restoredParentKeys = new Set();
	for (let i = 0; i < attachments.length; i++) {
		let item = attachments[i];
		let latest = refreshedItems[i];
		if (!latest || (latest.isTopLevelItem() && latest.isAttachment())) {
			continue;
		}
		let parentID = latest.parentItemID || latest.parentID;
		let parentItem = parentID ? recognizedParentsByID.get(parentID) : null;
		let originalMeta = originalMetaByKey && item && item.key ? originalMetaByKey.get(item.key) : null;
		if (!parentItem || !shouldRestoreOriginalTitle(parentItem, originalMeta)) {
			continue;
		}
		restoredTitleCandidates.push({ latest, parentItem, originalMeta });
	}

	for (let candidate of restoredTitleCandidates) {
		let { latest, originalMeta } = candidate;
		if (
			originalMeta.filename
			&& latest.attachmentFilename
			&& latest.attachmentFilename !== originalMeta.filename
			&& typeof latest.renameAttachmentFile == "function"
		) {
			try {
				await latest.renameAttachmentFile(originalMeta.filename);
			}
			catch (renameError) {
				Zotero.logError(renameError);
			}
		}
	}

	let pairsToSave = fallbackCandidates.map(candidate => ({
		primary: candidate.parentItem,
		secondary: candidate.latest,
		linkParent: true,
	}));

	for (let candidate of restoredTitleCandidates) {
		let { latest, parentItem, originalMeta } = candidate;
		let badTitle = getFieldSafe(parentItem, "title");
		let parentDedupKey = parentItem.id !== undefined && parentItem.id !== null
			? "id:" + parentItem.id
			: (parentItem.key ? "key:" + parentItem.key : "");
		if (!parentDedupKey || !restoredParentKeys.has(parentDedupKey)) {
			if (parentDedupKey) {
				restoredParentKeys.add(parentDedupKey);
			}
			parentItem.setField("title", originalMeta.title);
			log(
				"Preserving original title over institutional recognition for "
				+ (parentItem.key || latest.key || "item")
				+ ": '" + badTitle + "' -> '" + originalMeta.title + "'"
			);
		}
		if (typeof latest.setField == "function") {
			let restoredAttachmentTitle = originalMeta.rawTitle && originalMeta.rawTitle !== "PDF"
				? originalMeta.rawTitle
				: (originalMeta.filename || originalMeta.title);
			latest.setField("title", restoredAttachmentTitle);
		}
		pairsToSave.push({
			primary: parentItem,
			secondary: latest,
			linkParent: false,
		});
	}

	await saveItemPairs(pairsToSave);

	let fallbackParentsByIndex = new Map();
	for (let candidate of fallbackCandidates) {
		fallbackParentsByIndex.set(candidate.index, candidate.parentItem);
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
		throw createImportValidationError("filePath is required");
	}
	if (filePath.includes("\0")) {
		throw createImportValidationError("Invalid filePath: only regular PDF files inside the staging directory are allowed");
	}

	let invalidPathMessage = "Invalid filePath: only regular PDF files inside the staging directory are allowed";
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
		throw createImportValidationError("filePath is required");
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
			throw new Error("parentKey not found");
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
		// In --headless mode, querying the item immediately after importFromFile can
		// block the Zotero transaction. The next sync will recognize it
		// once the item is fully materialized.
		log("Headless import completed; fallback parent pending: " + attachment.key);
		result.fallbackPending = true;
	}
	else if (!parentItem && Zotero.RecognizeDocument.canRecognize(attachment)) {
		let originalMetaByKey = captureOriginalAttachmentMetaMap([attachment]);
		await Zotero.RecognizeDocument.recognizeItems([attachment]);
		result.fallbackParents = await postRecognizeFallback(libraryID, [attachment], originalMetaByKey);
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
		throw new Error("Only standalone attachments can be discarded");
	}
	await item.eraseTx();
	return { discarded: item.key };
}

function createXULElement(doc, name) {
	return doc.createXULElement ? doc.createXULElement(name) : doc.createElement(name);
}

function getStatusSnapshotPath() {
	let home = getHomeDir();
	return home ? stripTrailingSeparators(home) + STATUS_SNAPSHOT_REL_PATH : "";
}

function getSyncLogPaths() {
	let home = getHomeDir();
	if (!home) {
		return { logFilePath: "", logsDirPath: "" };
	}
	let base = stripTrailingSeparators(home);
	return {
		logFilePath: base + STATUS_TODAY_LOG_REL_PATH,
		logsDirPath: base + STATUS_LOG_DIR_REL_PATH,
	};
}

function createLocalNsIFile(filePath) {
	if (!filePath) {
		return null;
	}
	if (typeof Cc != "undefined" && typeof Ci != "undefined" && Cc["@mozilla.org/file/local;1"]) {
		let file = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
		file.initWithPath(filePath);
		return file;
	}
	if (typeof Zotero != "undefined" && Zotero && Zotero.File && typeof Zotero.File.pathToFile == "function") {
		return Zotero.File.pathToFile(filePath);
	}
	return null;
}

function openSyncLog() {
	let { logFilePath, logsDirPath } = getSyncLogPaths();
	if (!logFilePath && !logsDirPath) {
		return { ok: false, opened: "none", path: "" };
	}
	try {
		let todayLog = createLocalNsIFile(logFilePath);
		if (todayLog && typeof todayLog.exists == "function" && todayLog.exists()) {
			if (typeof todayLog.launch == "function") {
				try {
					todayLog.launch();
					return { ok: true, opened: "file", path: logFilePath };
				}
				catch (launchError) {
					log("failed to open daily log via launch; trying to reveal file: " + (launchError && launchError.message ? launchError.message : launchError));
				}
			}
			if (typeof todayLog.reveal == "function") {
				todayLog.reveal();
				return { ok: true, opened: "file", path: logFilePath };
			}
		}
		let logsDir = createLocalNsIFile(logsDirPath);
		if (logsDir && typeof logsDir.exists == "function" && logsDir.exists()) {
			if (typeof logsDir.reveal == "function") {
				try {
					logsDir.reveal();
					return { ok: true, opened: "directory", path: logsDirPath };
				}
				catch (revealError) {
					log("failed to reveal logs directory; trying launch: " + (revealError && revealError.message ? revealError.message : revealError));
				}
			}
			if (typeof logsDir.launch == "function") {
				logsDir.launch();
				return { ok: true, opened: "directory", path: logsDirPath };
			}
		}
	}
	catch (error) {
		if (typeof Zotero != "undefined" && Zotero && typeof Zotero.logError == "function") {
			Zotero.logError(error);
		}
		log("failed to open sync log: " + (error && error.message ? error.message : error));
	}
	return { ok: false, opened: "none", path: logsDirPath };
}

function getDesktopImportStagingRoot() {
	let rawPath = stripTrailingSeparators(getAllowedImportStagingDir());
	if (!rawPath) {
		return {
			exists: false,
			rawPath: "",
			canonicalPath: "",
		};
	}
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

function classifySnapshotReadError(error) {
	let name = error && typeof error.name == "string" ? error.name : "";
	let code = error && typeof error.code == "string" ? error.code : "";
	let message = error && typeof error.message == "string" ? error.message : String(error || "");
	let isMissing = name === "NotFoundError"
		|| code === "ENOENT"
		|| /not\s*found|no such file|does not exist|ENOENT|NS_ERROR_FILE_NOT_FOUND/i.test(message);
	if (isMissing) {
		return {
			reason: "missing",
			messageKey: "snapshot.error_missing",
			message: t("snapshot.error_missing"),
		};
	}
	return {
		reason: "unreadable",
		messageKey: "snapshot.error_unreadable",
		message: t("snapshot.error_unreadable"),
	};
}

async function readSyncStatusSnapshot(cache = null) {
	let hasCache = Boolean(cache && typeof cache == "object");
	let snapshotPath = getStatusSnapshotPath();
	if (!snapshotPath) {
		if (hasCache) {
			cache.raw = null;
			cache.snapshot = null;
		}
		return {
			state: "unavailable",
			reason: "unreadable",
			messageKey: "snapshot.error_not_found",
			message: t("snapshot.error_not_found"),
		};
	}

	let raw;
	try {
		raw = await Zotero.File.getContentsAsync(snapshotPath);
	}
	catch (error) {
		if (hasCache) {
			cache.raw = null;
			cache.snapshot = null;
		}
		log("failed to read local status file: " + (error && error.message ? error.message : error));
		let classified = classifySnapshotReadError(error);
		return {
			state: "unavailable",
			reason: classified.reason,
			messageKey: classified.messageKey,
			message: classified.message,
		};
	}

	if (hasCache && typeof raw == "string" && cache.raw === raw && cache.snapshot) {
		return cache.snapshot;
	}

	try {
		if (typeof raw != "string") {
			throw new Error("Non-text status content.");
		}
		let snapshot = JSON.parse(raw);
		if (!snapshot || typeof snapshot != "object" || Array.isArray(snapshot)) {
			throw new Error("Status file does not contain a JSON object.");
		}
		if (hasCache) {
			cache.raw = raw;
			cache.snapshot = snapshot;
		}
		return snapshot;
	}
	catch (error) {
		if (hasCache) {
			cache.raw = null;
			cache.snapshot = null;
		}
		log("failed to parse local status file: " + (error && error.message ? error.message : error));
		return {
			state: "unavailable",
			reason: "invalid",
			messageKey: "snapshot.error_invalid",
			message: t("snapshot.error_invalid"),
		};
	}
}

function isSnapshotStale(snapshot, nowMs = Date.now()) {
	if (!snapshot || snapshot.state != "running" || !snapshot.updatedAt) {
		return false;
	}
	let updatedMs = Date.parse(snapshot.updatedAt);
	if (isNaN(updatedMs)) {
		return false;
	}
	return (nowMs - updatedMs) > STATUS_STALE_THRESHOLD_MS;
}

function hasAttentionCounts(counts) {
	if (!counts || typeof counts != "object") {
		return false;
	}
	return ATTENTION_METRIC_KEYS.some((key) => Number(counts[key] || 0) > 0);
}

async function openTaggedReviewInZotero(tagName) {
	let mainWin = (typeof Zotero != "undefined" && Zotero && typeof Zotero.getMainWindow == "function")
		? Zotero.getMainWindow()
		: null;
	let pane = mainWin && mainWin.ZoteroPane;
	if (
		!pane ||
		(typeof pane.selectItems != "function" && typeof pane.selectItem != "function")
	) {
		return { ok: false, reason: "pane-unavailable", count: 0 };
	}
	if (typeof Zotero.Search != "function" || !Zotero.Libraries) {
		return { ok: false, reason: "search-unavailable", count: 0 };
	}
	try {
		let search = new Zotero.Search();
		search.libraryID = Zotero.Libraries.userLibraryID;
		search.addCondition("tag", "is", tagName);
		let foundIDs = await search.search();
		let itemIDs = Array.isArray(foundIDs)
			? foundIDs.filter((id) => id !== null && id !== undefined)
			: [];
		if (!itemIDs.length) {
			return { ok: false, reason: "not-found", count: 0 };
		}
		if (typeof mainWin.focus == "function") {
			mainWin.focus();
		}
		await revealItems(itemIDs.map((id) => ({ id })));
		return { ok: true, count: itemIDs.length, itemIDs };
	}
	catch (e) {
		if (typeof Zotero != "undefined" && Zotero && typeof Zotero.logError == "function") {
			Zotero.logError(e);
		}
		return { ok: false, reason: "error", count: 0 };
	}
}

async function openDuplicateReviewInZotero() {
	return openTaggedReviewInZotero(REVIEW_DUPLICATE_TAG);
}

async function openTitleReviewInZotero() {
	return openTaggedReviewInZotero(REVIEW_TITLE_TAG);
}

async function openNoOcrReviewInZotero() {
	return openTaggedReviewInZotero(NO_OCR_TAG);
}

async function handleTaggedReviewButtonClick(statusState, options) {
	let busyKey = options.busyKey;
	if (statusState[busyKey]) {
		return;
	}
	statusState[busyKey] = true;
	try {
		let outcome = await openTaggedReviewInZotero(options.tagName);
		let nowMs = Date.now();
		if (!outcome.ok) {
			let noticeSpec = outcome.reason == "not-found"
				? {
					tone: "warning",
					titleKey: options.notFoundTitleKey || "",
					title: options.notFoundTitle || "",
					helperKey: "notice.review_not_found_helper",
					helperParams: { tag: options.tagName },
					helper: t("notice.review_not_found_helper", { tag: options.tagName }),
				}
				: {
					tone: "warning",
					titleKey: options.unavailableTitleKey || "",
					title: options.unavailableTitle || "",
					helperKey: "notice.review_unavailable_helper",
					helper: t("notice.review_unavailable_helper"),
				};
			showTransientNotice(
				statusState,
				noticeSpec,
				options.triggerButton,
				nowMs
			);
		}
		else {
			if (statusState.transientNotice) {
				statusState.lastNoticeTriggerButton = null;
				setTransientNotice(statusState, null);
				if (statusState.lastSnapshot) {
					renderStatusWindow(statusState, statusState.lastSnapshot, nowMs);
				}
				else {
					clearAlertBoxWithoutSnapshot(statusState);
				}
			}
			let resolvedPurpose = resolveSnapshotText(
				options.reviewPurposeKey,
				null,
				options.reviewPurpose
			);
			let selectedMessage = outcome.count == 1
				? t("notice.review_selected_one", { purpose: resolvedPurpose })
				: t("notice.review_selected_many", { count: outcome.count, purpose: resolvedPurpose });
			statusState.lastPoliteAnnouncement = updateLiveRegion(
				statusState.statusLiveRegion,
				statusState.lastPoliteAnnouncement,
				selectedMessage
			);
		}
	}
	finally {
		statusState[busyKey] = false;
	}
}

function buildCompletedWarningGuidance(counts) {
	let hasAttention = hasAttentionCounts(counts);
	let driveDeletedTrashed = Number((counts && counts.driveDeletedTrashed) || 0);
	let driveDeleteBlocked = Number((counts && counts.driveDeleteBlocked) || 0);
	if (!hasAttention && driveDeletedTrashed <= 0) {
		return null;
	}
	let duplicateReview = Number(counts.duplicateReview || 0);
	let duplicateBlocks = Number(counts.duplicateBlocks || 0);
	let duplicateGroups = Number(counts.duplicateGroups || 0);
	let titleReview = Number(counts.titleReview || 0);
	let noOcr = Number(counts.noOcr || 0);
	let noOcrShortcuts = Number(counts.noOcrShortcuts || 0);
	let pendingImports = Number(counts.pendingImports || 0);
	let pending = Number(counts.pending || 0);
	let errors = Number(counts.errors || 0);
	let parts = [];

	if (driveDeleteBlocked > 0) {
		parts.push(
			driveDeleteBlocked == 1
				? t("warning.drive_delete_blocked_one")
				: t("warning.drive_delete_blocked_many", { count: driveDeleteBlocked })
		);
	}

	if (driveDeletedTrashed > 0) {
		parts.push(
			driveDeletedTrashed == 1
				? t("warning.drive_deleted_trashed_one")
				: t("warning.drive_deleted_trashed_many", { count: driveDeletedTrashed })
		);
	}

	if (duplicateReview > 0) {
		let blocksText = "";
		if (duplicateBlocks > 0) {
			blocksText = duplicateBlocks == 1
				? t("warning.dup_review_blocks_one")
				: t("warning.dup_review_blocks_many", { count: duplicateBlocks });
		}
		parts.push(
			duplicateReview == 1
				? t("warning.dup_review_one", { blocks: blocksText })
				: t("warning.dup_review_many", { count: duplicateReview, blocks: blocksText })
		);
	}
	if (duplicateBlocks > 0) {
		parts.push(
			duplicateBlocks == 1
				? t("warning.dup_blocks_one")
				: t("warning.dup_blocks_many", { count: duplicateBlocks })
		);
	}
	else if (duplicateReview <= 0 && duplicateGroups > 0) {
		parts.push(
			duplicateGroups == 1
				? t("warning.dup_groups_one")
				: t("warning.dup_groups_many", { count: duplicateGroups })
		);
	}

	if (titleReview > 0) {
		parts.push(
			titleReview == 1
				? t("warning.title_review_one")
				: t("warning.title_review_many", { count: titleReview })
		);
	}

	if (noOcr > 0) {
		let noOcrGuidance = noOcr == 1
			? t("warning.no_ocr_one")
			: t("warning.no_ocr_many", { count: noOcr });
		if (noOcrShortcuts > 0) {
			noOcrGuidance += " " + (
				noOcrShortcuts == 1
					? t("warning.no_ocr_shortcuts_one")
					: t("warning.no_ocr_shortcuts_many", { count: noOcrShortcuts })
			);
		}
		parts.push(noOcrGuidance);
	}

	if (pendingImports > 0) {
		parts.push(
			pendingImports == 1
				? t("warning.pending_imports_one")
				: t("warning.pending_imports_many", { count: pendingImports })
		);
	}

	if (pending > 0) {
		parts.push(
			pending == 1
				? t("warning.pending_one")
				: t("warning.pending_many", { count: pending })
		);
	}

	if (errors > 0) {
		parts.push(
			errors == 1
				? t("warning.errors_one")
				: t("warning.errors_many", { count: errors })
		);
	}

	return {
		title: hasAttention
			? t("warning.title")
			: t("warning.drive_deleted_trashed_title"),
		helper: parts.join("\n"),
	};
}

function statusTitle(state, stale = false, hasAttention = false) {
	if (state == "running" && stale) {
		return t("status.stale");
	}
	switch (state) {
		case "running":
			return t("status.running");
		case "completed":
			return hasAttention
				? t("status.completed_warnings")
				: t("status.completed");
		case "failed":
			return t("status.failed");
		default:
			return t("status.unavailable");
	}
}

var LAST_FORMATTED_TIMESTAMP_KEY = null;
var LAST_FORMATTED_TIMESTAMP_VALUE = "";

function formatTimestamp(value) {
	if (!value) {
		return t("updated.none");
	}
	let cacheKey = getPreferredLocale() + "|" + value;
	if (cacheKey === LAST_FORMATTED_TIMESTAMP_KEY) {
		return LAST_FORMATTED_TIMESTAMP_VALUE;
	}
	let timestamp = new Date(value);
	let formatted = isNaN(timestamp.getTime()) ? value : timestamp.toLocaleString(getPreferredLocale());
	LAST_FORMATTED_TIMESTAMP_KEY = cacheKey;
	LAST_FORMATTED_TIMESTAMP_VALUE = formatted;
	return formatted;
}

function appendStatusElement(doc, parent, name, text, className) {
	let element = doc.createElement(name);
	if (className) {
		element.className = className;
	}
	if (text) {
		element.textContent = text;
	}
	parent.appendChild(element);
	return element;
}

function appendStatusMetric(doc, row, label) {
	let item = appendStatusElement(doc, row, "span", "", "status-metric");
	appendStatusElement(doc, item, "span", label + ": ", "status-metric-label");
	let value = appendStatusElement(doc, item, "strong", "0", "status-metric-value");
	return value;
}

function getStatusWindowStyles() {
	return [
		":root {",
		"  color-scheme: light dark;",
		"  --status-muted-text: color-mix(in srgb, CanvasText 70%, Canvas);",
		"  --status-btn-border: color-mix(in srgb, CanvasText 50%, Canvas);",
		"}",
		"*, *::before, *::after {",
		"  box-sizing: border-box;",
		"}",
		"html, body {",
		"  margin: 0;",
		"  padding: 0;",
		"  height: 100%;",
		"  overflow: hidden;",
		"}",
		"body {",
		"  color-scheme: light dark;",
		"  background-color: Canvas;",
		"  color: CanvasText;",
		"  font: menu;",
		"  font-size: 13px;",
		"  line-height: 1.4;",
		"  min-width: 0;",
		"  width: 100%;",
		"  display: flex;",
		"  flex-direction: column;",
		"}",
		"h1, p {",
		"  margin: 0;",
		"}",
		".status-main {",
		"  flex: 1 1 auto;",
		"  min-height: 0;",
		"  overflow-y: auto;",
		"  display: flex;",
		"  flex-direction: column;",
		"  gap: 10px;",
		"  min-width: 0;",
		"  width: 100%;",
		"  padding: 14px 22px 12px 22px;",
		"}",
		".status-main:focus-visible {",
		"  outline: 2px solid AccentColor;",
		"  outline-offset: -2px;",
		"}",
		".status-header {",
		"  display: flex;",
		"  flex-direction: column;",
		"  gap: 4px;",
		"  min-width: 0;",
		"}",
		".status-header-top {",
		"  display: flex;",
		"  align-items: flex-start;",
		"  justify-content: space-between;",
		"  gap: 10px;",
		"  min-width: 0;",
		"}",
		".status-lang-toggle {",
		"  flex-shrink: 0;",
		"  padding: 3px 9px;",
		"  font-size: 0.82rem;",
		"  font-weight: 600;",
		"}",
		".status-title {",
		"  font-size: 1.25rem;",
		"  font-weight: 700;",
		"  line-height: 1.3;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-stage {",
		"  color: var(--status-muted-text);",
		"  font-size: 0.95rem;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-progress-section {",
		"  display: flex;",
		"  flex-direction: column;",
		"  gap: 7px;",
		"  min-width: 0;",
		"}",
		".status-progress {",
		"  width: 100%;",
		"  height: 10px;",
		"}",
		".status-progress-label {",
		"  font-size: 0.92rem;",
		"  font-variant-numeric: tabular-nums;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-summary {",
		"  border-top: 1px solid color-mix(in srgb, CanvasText 14%, Canvas);",
		"  border-bottom: 1px solid color-mix(in srgb, CanvasText 14%, Canvas);",
		"  padding: 8px 0;",
		"  display: flex;",
		"  flex-direction: column;",
		"  gap: 6px;",
		"  min-width: 0;",
		"}",
		".status-summary-row {",
		"  display: flex;",
		"  flex-wrap: wrap;",
		"  align-items: center;",
		"  justify-content: flex-start;",
		"  gap: 6px 14px;",
		"  font-size: 0.92rem;",
		"  font-variant-numeric: tabular-nums;",
		"  min-width: 0;",
		"}",
		".status-summary-row + .status-summary-row {",
		"  border-top: 1px solid color-mix(in srgb, CanvasText 8%, Canvas);",
		"  padding-top: 6px;",
		"}",
		".status-metric {",
		"  display: inline-block;",
		"  white-space: nowrap;",
		"  min-width: 0;",
		"  max-width: 100%;",
		"}",
		".status-metric.is-warning,",
		".status-metric.is-error {",
		"  padding: 1px 7px;",
		"  border-radius: 999px;",
		"  border: 1px solid transparent;",
		"}",
		".status-metric.is-warning {",
		"  background-color: #fef3c7;",
		"  border-color: #fde68a;",
		"  color: #92400e;",
		"}",
		".status-metric.is-warning .status-metric-label {",
		"  color: #92400e;",
		"}",
		".status-metric.is-warning .status-metric-value {",
		"  font-weight: 700;",
		"  color: #78350f;",
		"}",
		".status-metric.is-error {",
		"  background-color: #fee2e2;",
		"  border-color: #fecaca;",
		"  color: #991b1b;",
		"}",
		".status-metric.is-error .status-metric-label {",
		"  color: #991b1b;",
		"}",
		".status-metric.is-error .status-metric-value {",
		"  font-weight: 700;",
		"  color: #7f1d1d;",
		"}",
		".status-metric-label {",
		"  color: var(--status-muted-text);",
		"}",
		".status-metric-value {",
		"  font-weight: 600;",
		"  color: CanvasText;",
		"}",
		".status-alert {",
		"  border-radius: 4px;",
		"  padding: 9px 12px;",
		"  display: flex;",
		"  align-items: flex-start;",
		"  justify-content: space-between;",
		"  gap: 10px;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-alert-content {",
		"  flex: 1 1 auto;",
		"  display: flex;",
		"  flex-direction: column;",
		"  gap: 3px;",
		"  min-width: 0;",
		"}",
		".status-alert-dismiss {",
		"  appearance: none;",
		"  flex-shrink: 0;",
		"  display: inline-flex;",
		"  align-items: center;",
		"  justify-content: center;",
		"  min-width: 24px;",
		"  min-height: 24px;",
		"  padding: 0;",
		"  border: 1px solid transparent;",
		"  border-radius: 4px;",
		"  background: transparent;",
		"  color: inherit;",
		"  font: inherit;",
		"  font-size: 1.1rem;",
		"  line-height: 1;",
		"  cursor: pointer;",
		"}",
		".status-alert-dismiss:hover {",
		"  background-color: color-mix(in srgb, currentColor 12%, transparent);",
		"}",
		".status-alert-dismiss:active {",
		"  background-color: color-mix(in srgb, currentColor 20%, transparent);",
		"}",
		".status-alert-dismiss:focus-visible {",
		"  outline: 2px solid currentColor;",
		"  outline-offset: 2px;",
		"}",
		".status-alert.is-error {",
		"  background-color: #fef2f2;",
		"  border: 1px solid #fecaca;",
		"  border-left: 3px solid #dc2626;",
		"  color: #991b1b;",
		"}",
		".status-alert.is-warning {",
		"  background-color: #fffbeb;",
		"  border: 1px solid #fde68a;",
		"  border-left: 3px solid #d97706;",
		"  color: #92400e;",
		"}",
		".status-alert-title {",
		"  font-weight: 600;",
		"  font-size: 0.92rem;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-alert-helper {",
		"  font-size: 0.88rem;",
		"  opacity: 0.92;",
		"  white-space: pre-line;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-readonly-note {",
		"  color: var(--status-muted-text);",
		"  font-size: 0.88rem;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-updated {",
		"  color: var(--status-muted-text);",
		"  font-size: 0.85rem;",
		"  font-variant-numeric: tabular-nums;",
		"  min-width: 0;",
		"  overflow-wrap: anywhere;",
		"}",
		".status-footer {",
		"  flex-shrink: 0;",
		"  border-top: 1px solid color-mix(in srgb, CanvasText 14%, Canvas);",
		"  background-color: color-mix(in srgb, CanvasText 3%, Canvas);",
		"  padding: 10px 22px;",
		"  display: flex;",
		"  flex-wrap: wrap;",
		"  align-items: center;",
		"  justify-content: space-between;",
		"  gap: 8px 12px;",
		"  min-width: 0;",
		"  width: 100%;",
		"}",
		".status-footer-left {",
		"  display: flex;",
		"  flex-wrap: wrap;",
		"  align-items: center;",
		"  gap: 8px;",
		"  min-width: 0;",
		"}",
		".status-btn {",
		"  appearance: none;",
		"  background-color: ButtonFace;",
		"  color: ButtonText;",
		"  border: 1px solid var(--status-btn-border);",
		"  border-radius: 5px;",
		"  padding: 6px 13px;",
		"  font: inherit;",
		"  font-size: 0.92rem;",
		"  font-weight: 500;",
		"  cursor: pointer;",
		"  line-height: 1.3;",
		"}",
		".status-btn:hover:not(:disabled):not([aria-disabled=\"true\"]) {",
		"  background-color: color-mix(in srgb, ButtonFace 86%, CanvasText 14%);",
		"}",
		".status-btn:active:not(:disabled):not([aria-disabled=\"true\"]) {",
		"  background-color: color-mix(in srgb, ButtonFace 76%, CanvasText 24%);",
		"}",
		".status-btn:focus-visible {",
		"  outline: 2px solid AccentColor;",
		"  outline-offset: 2px;",
		"}",
		".status-btn:disabled,",
		".status-btn[aria-disabled=\"true\"] {",
		"  opacity: 0.65;",
		"  cursor: progress;",
		"}",
		".status-btn.is-highlighted {",
		"  background-color: AccentColor;",
		"  border-color: AccentColor;",
		"  color: AccentColorText;",
		"  font-weight: 600;",
		"}",
		".status-btn.is-highlighted:hover:not(:disabled):not([aria-disabled=\"true\"]) {",
		"  background-color: color-mix(in srgb, AccentColor 88%, CanvasText 12%);",
		"  border-color: color-mix(in srgb, AccentColor 88%, CanvasText 12%);",
		"}",
		".status-btn.is-highlighted:active:not(:disabled):not([aria-disabled=\"true\"]) {",
		"  background-color: color-mix(in srgb, AccentColor 78%, CanvasText 22%);",
		"  border-color: color-mix(in srgb, AccentColor 78%, CanvasText 22%);",
		"}",
		"[hidden] {",
		"  display: none !important;",
		"}",
		"@media (prefers-color-scheme: dark) {",
		"  .status-metric.is-warning {",
		"    background-color: #3a2a10;",
		"    border-color: #92400e;",
		"    color: #fde68a;",
		"  }",
		"  .status-metric.is-warning .status-metric-label {",
		"    color: #fde68a;",
		"  }",
		"  .status-metric.is-warning .status-metric-value {",
		"    color: #fef3c7;",
		"  }",
		"  .status-metric.is-error {",
		"    background-color: #3b1518;",
		"    border-color: #7f1d1d;",
		"    color: #fecaca;",
		"  }",
		"  .status-metric.is-error .status-metric-label {",
		"    color: #fecaca;",
		"  }",
		"  .status-metric.is-error .status-metric-value {",
		"    color: #fee2e2;",
		"  }",
		"  .status-alert.is-error {",
		"    background-color: #3b1518;",
		"    border-color: #7f1d1d;",
		"    border-left-color: #f87171;",
		"    color: #fecaca;",
		"  }",
		"  .status-alert.is-warning {",
		"    background-color: #3a2a10;",
		"    border-color: #92400e;",
		"    border-left-color: #fbbf24;",
		"    color: #fde68a;",
		"  }",
		"  .status-alert-dismiss:hover {",
		"    background-color: color-mix(in srgb, currentColor 18%, transparent);",
		"  }",
		"  .status-alert-dismiss:focus-visible {",
		"    outline: 2px solid currentColor;",
		"    outline-offset: 2px;",
		"    background-color: color-mix(in srgb, currentColor 14%, transparent);",
		"  }",
		"}",
		"@media (forced-colors: active) {",
		"  :root {",
		"    --status-muted-text: CanvasText;",
		"    --status-btn-border: ButtonBorder;",
		"  }",
		"  .status-metric.is-warning,",
		"  .status-metric.is-error {",
		"    background-color: Canvas;",
		"    border-color: CanvasText;",
		"    color: CanvasText;",
		"    forced-color-adjust: auto;",
		"  }",
		"  .status-metric.is-warning .status-metric-label,",
		"  .status-metric.is-warning .status-metric-value,",
		"  .status-metric.is-error .status-metric-label,",
		"  .status-metric.is-error .status-metric-value {",
		"    color: CanvasText;",
		"  }",
		"  .status-btn:focus-visible {",
		"    outline: 2px solid Highlight;",
		"    outline-offset: 2px;",
		"  }",
		"}",
	].join("\n");
}

function setMetricTone(valueEl, tone) {
	let container = valueEl && valueEl.parentNode;
	if (!container) {
		return;
	}
	let isWarning = tone == "warning";
	let isError = tone == "error";
	if (container.classList && typeof container.classList.toggle == "function") {
		container.classList.toggle("is-warning", isWarning);
		container.classList.toggle("is-error", isError);
	}
	else {
		container.className = "status-metric"
			+ (isWarning ? " is-warning" : "")
			+ (isError ? " is-error" : "");
	}
}

function setMetricVisible(valueEl, visible) {
	let container = valueEl && valueEl.parentNode;
	if (!container) {
		return;
	}
	container.hidden = !visible;
}

function setButtonHighlighted(button, highlighted) {
	if (!button) {
		return;
	}
	if (button.classList && typeof button.classList.toggle == "function") {
		button.classList.toggle("is-highlighted", Boolean(highlighted));
	}
	else {
		button.className = highlighted ? "status-btn is-highlighted" : "status-btn";
	}
	if (typeof button.setAttribute == "function" && typeof button.removeAttribute == "function") {
		if (highlighted) {
			button.setAttribute("data-highlighted", "true");
		}
		else {
			button.removeAttribute("data-highlighted");
		}
	}
}

function updateLiveRegion(region, previousText, nextText) {
	let normalized = nextText || "";
	if (!region || normalized === (previousText || "")) {
		return previousText || "";
	}
	region.textContent = normalized;
	return normalized;
}

function setTransientNotice(statusState, notice) {
	if (!statusState) {
		return null;
	}
	if (!notice) {
		statusState.transientNotice = null;
		return null;
	}
	statusState.transientNotice = {
		tone: notice.tone == "error" ? "error" : "warning",
		title: notice.title || "",
		titleKey: typeof notice.titleKey == "string" && notice.titleKey ? notice.titleKey : "",
		titleParams: notice.titleParams && typeof notice.titleParams == "object" ? notice.titleParams : null,
		helper: notice.helper || "",
		helperKey: typeof notice.helperKey == "string" && notice.helperKey ? notice.helperKey : "",
		helperParams: notice.helperParams && typeof notice.helperParams == "object" ? notice.helperParams : null,
	};
	return statusState.transientNotice;
}

function resolveTransientNoticeText(notice) {
	if (!notice) {
		return { title: "", helper: "" };
	}
	return {
		title: resolveSnapshotText(notice.titleKey, notice.titleParams, notice.title),
		helper: resolveSnapshotText(notice.helperKey, notice.helperParams, notice.helper),
	};
}

function renderTransientNoticeWithoutSnapshot(statusState, notice) {
	if (!statusState || !notice) {
		return;
	}
	let resolvedNotice = resolveTransientNoticeText(notice);
	statusState.lastRenderKey = null;
	if (statusState.alertBox) {
		statusState.alertBox.hidden = false;
		statusState.alertBox.className = notice.tone == "error"
			? "status-alert is-error"
			: "status-alert is-warning";
	}
	if (statusState.alertTitle) {
		statusState.alertTitle.textContent = resolvedNotice.title;
	}
	if (statusState.alertHelper) {
		statusState.alertHelper.textContent = resolvedNotice.helper;
	}
	if (statusState.alertDismissButton) {
		statusState.alertDismissButton.hidden = false;
	}
	statusState.lastAlertAnnouncement = updateLiveRegion(
		statusState.alertLiveRegion,
		statusState.lastAlertAnnouncement,
		[resolvedNotice.title, resolvedNotice.helper].filter(Boolean).join(" ")
	);
}

function getActiveTransientNotice(statusState) {
	let notice = statusState && statusState.transientNotice;
	return notice || null;
}

function clearAlertBoxWithoutSnapshot(statusState) {
	if (!statusState) {
		return;
	}
	statusState.lastRenderKey = null;
	if (statusState.alertBox) {
		statusState.alertBox.hidden = true;
	}
	if (statusState.alertTitle) {
		statusState.alertTitle.textContent = "";
	}
	if (statusState.alertHelper) {
		statusState.alertHelper.textContent = "";
	}
	if (statusState.alertDismissButton) {
		statusState.alertDismissButton.hidden = true;
	}
	statusState.lastAlertAnnouncement = updateLiveRegion(
		statusState.alertLiveRegion,
		statusState.lastAlertAnnouncement,
		""
	);
}

function showTransientNotice(statusState, noticeSpec, triggerButton = null, nowMs = Date.now()) {
	if (!statusState) {
		return null;
	}
	let notice = setTransientNotice(statusState, noticeSpec);
	statusState.lastNoticeTriggerButton = triggerButton || null;
	scheduleStatusPolling(statusState, STATUS_POLL_INTERVAL_MS);
	if (statusState.lastSnapshot) {
		renderStatusWindow(statusState, statusState.lastSnapshot, nowMs);
	}
	else if (notice) {
		renderTransientNoticeWithoutSnapshot(statusState, notice);
	}
	return notice;
}

function dismissTransientNotice(statusState, nowMs = Date.now()) {
	if (!statusState) {
		return;
	}
	let preferredFocus = statusState.lastNoticeTriggerButton || null;
	statusState.lastNoticeTriggerButton = null;
	setTransientNotice(statusState, null);
	if (statusState.lastSnapshot) {
		renderStatusWindow(statusState, statusState.lastSnapshot, nowMs);
	}
	else {
		clearAlertBoxWithoutSnapshot(statusState);
	}
	let focusCandidates = [
		preferredFocus,
		statusState.openLogButton,
		statusState.refreshButton,
	];
	let focusTarget = null;
	for (let candidate of focusCandidates) {
		if (
			candidate &&
			!candidate.disabled &&
			!candidate.hidden &&
			typeof candidate.focus == "function"
		) {
			focusTarget = candidate;
			break;
		}
	}
	if (focusTarget) {
		focusTarget.focus();
	}
}

function hasLocaleKey(key, locale = null) {
	if (typeof key != "string" || !key) {
		return false;
	}
	let resolved = locale ? normalizeLocale(locale) : getPreferredLocale();
	let catalog = LOCALE_CATALOGS[resolved] || LOCALE_CATALOGS[DEFAULT_LOCALE] || {};
	let fallback = LOCALE_CATALOGS[DEFAULT_LOCALE] || {};
	return (
		Object.prototype.hasOwnProperty.call(catalog, key) ||
		Object.prototype.hasOwnProperty.call(fallback, key)
	);
}

function resolveSnapshotText(key, params, fallbackText) {
	if (typeof key == "string" && key && hasLocaleKey(key)) {
		let resolvedParams = params && typeof params == "object" ? params : null;
		return t(key, resolvedParams);
	}
	return fallbackText ? String(fallbackText) : "";
}

function formatCount(value) {
	let numeric = Number(value || 0);
	if (!Number.isFinite(numeric)) {
		numeric = 0;
	}
	try {
		if (typeof Intl != "undefined" && Intl && typeof Intl.NumberFormat == "function") {
			return new Intl.NumberFormat(getPreferredLocale()).format(numeric);
		}
	}
	catch (_e) {
		// Fall back to String() if Intl.NumberFormat is unavailable.
	}
	return String(numeric);
}

function resolveStatusProgress(snapshot) {
	let unavailable = snapshot && snapshot.state == "unavailable";
	if (unavailable) {
		return {
			indeterminate: false,
			percent: 0,
			text: t("progress.unavailable"),
		};
	}
	let progress = snapshot && snapshot.progress ? snapshot.progress : {};
	let processed = Number(progress.processed || 0);
	let total = Number(progress.total || 0);
	let isRunning = Boolean(snapshot && snapshot.state == "running");
	let phaseProgress = snapshot && snapshot.phaseProgress && typeof snapshot.phaseProgress == "object"
		? snapshot.phaseProgress
		: null;
	let resolvedStage = resolveSnapshotText(
		snapshot && snapshot.stageKey,
		snapshot && snapshot.stageParams,
		snapshot && snapshot.stage
	);

	if (isRunning && phaseProgress) {
		let mode = phaseProgress.mode ? String(phaseProgress.mode) : "";
		let label = resolveSnapshotText(
			phaseProgress.labelKey,
			phaseProgress.labelParams,
			phaseProgress.label
		);
		if (mode == "indeterminate") {
			let fallbackLabel = resolvedStage
				? resolvedStage + "..."
				: t("progress.running_fallback");
			return {
				indeterminate: true,
				percent: 0,
				text: label || fallbackLabel,
			};
		}
		if (mode == "determinate") {
			let rawCompleted = Number(phaseProgress.completed || 0);
			let rawTotal = Number(phaseProgress.total || 0);
			let phaseCompleted = Number.isFinite(rawCompleted) ? Math.max(0, rawCompleted) : 0;
			let phaseTotal = Number.isFinite(rawTotal) ? Math.max(0, rawTotal) : 0;
			if (phaseTotal > 0) {
				let phasePercent = Math.min(100, Math.max(0, Math.round((phaseCompleted / phaseTotal) * 100)));
				let labelPrefix = label || t("progress.default_label");
				return {
					indeterminate: false,
					percent: phasePercent,
					text: t("progress.determinate", {
						label: labelPrefix,
						completed: phaseCompleted,
						total: phaseTotal,
						percent: phasePercent,
					}),
				};
			}
			let fallbackLabel = resolvedStage
				? resolvedStage + "..."
				: t("progress.preparing");
			return {
				indeterminate: true,
				percent: 0,
				text: label || fallbackLabel,
			};
		}
	}

	let percent = total > 0 ? Math.min(100, Math.max(0, Math.round((processed / total) * 100))) : 0;
	let isPreparing = isRunning && total <= 0;
	if (isPreparing) {
		return {
			indeterminate: true,
			percent: 0,
			text: t("progress.preparing"),
		};
	}
	return {
		indeterminate: false,
		percent,
		text: total > 0
			? t("progress.pdfs", { processed, total, percent })
			: t("progress.no_pdfs"),
	};
}

function buildStatusRenderKey(snapshot, stale, activeNotice) {
	let progress = snapshot && snapshot.progress ? snapshot.progress : {};
	let phaseProgress = snapshot && snapshot.phaseProgress && typeof snapshot.phaseProgress == "object"
		? snapshot.phaseProgress
		: {};
	let counts = snapshot && snapshot.counts ? snapshot.counts : {};
	let resolvedNotice = activeNotice ? resolveTransientNoticeText(activeNotice) : null;
	return JSON.stringify([
		getPreferredLocale(),
		snapshot && snapshot.state ? snapshot.state : "",
		snapshot && snapshot.reason ? snapshot.reason : "",
		snapshot && snapshot.message ? snapshot.message : "",
		snapshot && snapshot.messageKey ? String(snapshot.messageKey) : "",
		snapshot && snapshot.messageParams && typeof snapshot.messageParams == "object"
			? snapshot.messageParams
			: null,
		snapshot && snapshot.stage ? snapshot.stage : "",
		snapshot && snapshot.stageKey ? String(snapshot.stageKey) : "",
		snapshot && snapshot.stageParams && typeof snapshot.stageParams == "object"
			? snapshot.stageParams
			: null,
		snapshot && snapshot.phase ? snapshot.phase : "",
		snapshot && snapshot.lastError ? snapshot.lastError : "",
		snapshot && snapshot.updatedAt ? snapshot.updatedAt : "",
		snapshot && snapshot.completedAt ? snapshot.completedAt : "",
		Number(progress.processed || 0),
		Number(progress.total || 0),
		phaseProgress.mode ? String(phaseProgress.mode) : "",
		phaseProgress.label ? String(phaseProgress.label) : "",
		phaseProgress.labelKey ? String(phaseProgress.labelKey) : "",
		phaseProgress.labelParams && typeof phaseProgress.labelParams == "object"
			? phaseProgress.labelParams
			: null,
		phaseProgress.completed !== undefined && phaseProgress.completed !== null
			? Number(phaseProgress.completed)
			: "",
		phaseProgress.total !== undefined && phaseProgress.total !== null
			? Number(phaseProgress.total)
			: "",
		Number(counts.added || 0),
		Number(counts.existing || 0),
		Number(counts.pending || 0),
		Number(counts.pendingImports || 0),
		Number(counts.errors || 0),
		Number(counts.duplicateBlocks || 0),
		Number(counts.duplicateReview || 0),
		Number(counts.duplicateGroups || 0),
		Number(counts.titleReview || 0),
		Number(counts.driveDeletedTrashed || 0),
		Number(counts.driveDeleteBlocked || 0),
		Number(counts.noOcr || 0),
		Number(counts.noOcrShortcuts || 0),
		Boolean(stale),
		activeNotice ? activeNotice.tone : "",
		activeNotice ? activeNotice.titleKey : "",
		activeNotice ? activeNotice.titleParams : null,
		resolvedNotice ? resolvedNotice.title : "",
		activeNotice ? activeNotice.helperKey : "",
		activeNotice ? activeNotice.helperParams : null,
		resolvedNotice ? resolvedNotice.helper : "",
	]);
}

function renderStatusWindow(statusState, snapshot, nowMs = Date.now()) {
	let previousSnapshot = statusState.lastSnapshot;
	statusState.lastSnapshot = snapshot;
	let unavailable = snapshot.state == "unavailable";
	let failed = snapshot.state == "failed";
	let stale = !unavailable && isSnapshotStale(snapshot, nowMs);
	if (
		previousSnapshot &&
		previousSnapshot.state == "unavailable" &&
		(snapshot.state == "running" || snapshot.state == "completed")
	) {
		setTransientNotice(statusState, null);
	}
	let activeNotice = getActiveTransientNotice(statusState);
	let renderKey = buildStatusRenderKey(snapshot, stale, activeNotice);
	if (statusState.lastRenderKey === renderKey) {
		return false;
	}
	statusState.lastRenderKey = renderKey;
	let counts = snapshot.counts || {};
	let resolvedProgress = resolveStatusProgress(snapshot);
	let hasAttention = !unavailable && hasAttentionCounts(counts);
	let completedWarning = snapshot.state == "completed" ? buildCompletedWarningGuidance(counts) : null;
	let titleText = statusTitle(snapshot.state, stale, hasAttention);
	let resolvedStage = resolveSnapshotText(snapshot.stageKey, snapshot.stageParams, snapshot.stage);
	let stageText = unavailable
		? t("stage.unavailable")
		: (resolvedStage || t("stage.waiting"));
	let progressText = resolvedProgress.text;

	statusState.title.textContent = titleText;
	statusState.stage.textContent = stageText;

	statusState.progressSection.hidden = unavailable;
	statusState.progress.hidden = unavailable;
	if (!unavailable) {
		if (resolvedProgress.indeterminate) {
			if (typeof statusState.progress.removeAttribute == "function") {
				statusState.progress.removeAttribute("value");
			}
			statusState.progressLabel.textContent = progressText;
		}
		else {
			statusState.progress.max = 100;
			statusState.progress.value = resolvedProgress.percent;
			if (typeof statusState.progress.setAttribute == "function") {
				statusState.progress.setAttribute("value", String(resolvedProgress.percent));
			}
			statusState.progressLabel.textContent = progressText;
		}
	}

	let addedCount = unavailable ? 0 : Number(counts.added || 0);
	let existingCount = unavailable ? 0 : Number(counts.existing || 0);
	let pendingCount = unavailable ? 0 : Number(counts.pending || 0);
	let pendingImportsCount = unavailable ? 0 : Number(counts.pendingImports || 0);
	let errorsCount = unavailable ? 0 : Number(counts.errors || 0);
	let duplicateBlocksCount = unavailable ? 0 : Number(counts.duplicateBlocks || 0);
	let duplicateReviewCount = unavailable ? 0 : Number(counts.duplicateReview || 0);
	let duplicateGroupsCount = unavailable ? 0 : Number(counts.duplicateGroups || 0);
	let titleReviewCount = unavailable ? 0 : Number(counts.titleReview || 0);
	let driveDeletedTrashedCount = unavailable ? 0 : Number(counts.driveDeletedTrashed || 0);
	let driveDeleteBlockedCount = unavailable ? 0 : Number(counts.driveDeleteBlocked || 0);
	let noOcrCount = unavailable ? 0 : Number(counts.noOcr || 0);

	statusState.summarySection.hidden = unavailable;
	if (!unavailable) {
		statusState.metrics.added.textContent = formatCount(addedCount);
		setMetricTone(statusState.metrics.added, null);
		setMetricVisible(statusState.metrics.added, true);
		statusState.metrics.existing.textContent = formatCount(existingCount);
		setMetricTone(statusState.metrics.existing, null);
		setMetricVisible(statusState.metrics.existing, true);
		statusState.metrics.driveDeletedTrashed.textContent = formatCount(driveDeletedTrashedCount);
		setMetricTone(statusState.metrics.driveDeletedTrashed, null);
		setMetricVisible(statusState.metrics.driveDeletedTrashed, driveDeletedTrashedCount > 0);
		statusState.metrics.pending.textContent = formatCount(pendingCount);
		setMetricTone(statusState.metrics.pending, pendingCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.pending, pendingCount > 0);
		statusState.metrics.pendingImports.textContent = formatCount(pendingImportsCount);
		setMetricTone(statusState.metrics.pendingImports, pendingImportsCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.pendingImports, pendingImportsCount > 0);
		statusState.metrics.errors.textContent = formatCount(errorsCount);
		setMetricTone(statusState.metrics.errors, errorsCount > 0 ? "error" : null);
		setMetricVisible(statusState.metrics.errors, errorsCount > 0);
		statusState.metrics.driveDeleteBlocked.textContent = formatCount(driveDeleteBlockedCount);
		setMetricTone(statusState.metrics.driveDeleteBlocked, driveDeleteBlockedCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.driveDeleteBlocked, driveDeleteBlockedCount > 0);
		statusState.metrics.duplicateBlocks.textContent = formatCount(duplicateBlocksCount);
		setMetricTone(statusState.metrics.duplicateBlocks, duplicateBlocksCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.duplicateBlocks, duplicateBlocksCount > 0);
		statusState.metrics.duplicateReview.textContent = formatCount(duplicateReviewCount);
		setMetricTone(statusState.metrics.duplicateReview, duplicateReviewCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.duplicateReview, duplicateReviewCount > 0);
		statusState.metrics.duplicateGroups.textContent = formatCount(duplicateGroupsCount);
		setMetricTone(statusState.metrics.duplicateGroups, duplicateGroupsCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.duplicateGroups, duplicateGroupsCount > 0);
		statusState.metrics.titleReview.textContent = formatCount(titleReviewCount);
		setMetricTone(statusState.metrics.titleReview, titleReviewCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.titleReview, titleReviewCount > 0);
		statusState.metrics.noOcr.textContent = formatCount(noOcrCount);
		setMetricTone(statusState.metrics.noOcr, noOcrCount > 0 ? "warning" : null);
		setMetricVisible(statusState.metrics.noOcr, noOcrCount > 0);
		let hasExceptionMetrics = errorsCount > 0
			|| driveDeleteBlockedCount > 0
			|| duplicateBlocksCount > 0
			|| duplicateReviewCount > 0
			|| duplicateGroupsCount > 0
			|| titleReviewCount > 0
			|| noOcrCount > 0;
		let secondaryRow = statusState.summaryRowSecondary
			|| (statusState.metrics.errors
				&& statusState.metrics.errors.parentNode
				&& statusState.metrics.errors.parentNode.parentNode);
		if (secondaryRow) {
			secondaryRow.hidden = !hasExceptionMetrics;
		}
	}

	let resolvedNotice = activeNotice ? resolveTransientNoticeText(activeNotice) : null;
	if (activeNotice) {
		statusState.alertBox.hidden = false;
		statusState.alertBox.className = activeNotice.tone == "error"
			? "status-alert is-error"
			: "status-alert is-warning";
		statusState.alertTitle.textContent = resolvedNotice.title;
		statusState.alertHelper.textContent = resolvedNotice.helper;
		if (statusState.alertDismissButton) {
			statusState.alertDismissButton.hidden = false;
		}
	}
	else if (unavailable) {
		statusState.alertBox.hidden = false;
		statusState.alertBox.className = snapshot.reason == "missing"
			? "status-alert is-warning"
			: "status-alert is-error";
		statusState.alertTitle.textContent = resolveSnapshotText(
			snapshot.messageKey,
			snapshot.messageParams,
			snapshot.message || t("alert.unavailable_title")
		);
		statusState.alertHelper.textContent = t("alert.unavailable_helper");
		if (statusState.alertDismissButton) {
			statusState.alertDismissButton.hidden = true;
		}
	}
	else if (snapshot.lastError) {
		statusState.alertBox.hidden = false;
		statusState.alertBox.className = "status-alert is-error";
		statusState.alertTitle.textContent = t("alert.last_error", { error: snapshot.lastError });
		statusState.alertHelper.textContent = stale
			? t("alert.last_error_stale_helper")
			: t("alert.last_error_helper");
		if (statusState.alertDismissButton) {
			statusState.alertDismissButton.hidden = true;
		}
	}
	else if (stale) {
		statusState.alertBox.hidden = false;
		statusState.alertBox.className = "status-alert is-warning";
		statusState.alertTitle.textContent = t("alert.stale_title");
		statusState.alertHelper.textContent = t("alert.stale_helper");
		if (statusState.alertDismissButton) {
			statusState.alertDismissButton.hidden = true;
		}
	}
	else if (completedWarning) {
		statusState.alertBox.hidden = false;
		statusState.alertBox.className = "status-alert is-warning";
		statusState.alertTitle.textContent = completedWarning.title;
		statusState.alertHelper.textContent = completedWarning.helper;
		if (statusState.alertDismissButton) {
			statusState.alertDismissButton.hidden = true;
		}
	}
	else {
		statusState.alertBox.hidden = true;
		statusState.alertTitle.textContent = "";
		statusState.alertHelper.textContent = "";
		if (statusState.alertDismissButton) {
			statusState.alertDismissButton.hidden = true;
		}
	}

	statusState.readonlyNote.hidden = !unavailable;
	statusState.updated.textContent = t("updated.label", {
		timestamp: formatTimestamp(snapshot.updatedAt || snapshot.completedAt),
	});
	let hasDuplicateReview = !unavailable && duplicateReviewCount > 0;
	let hasTitleReview = !unavailable && titleReviewCount > 0;
	let hasNoOcrReview = !unavailable && noOcrCount > 0;
	let urgentLogPriority = stale || failed || Boolean(snapshot.lastError);
	let highlightReviewDuplicates = !urgentLogPriority && hasDuplicateReview;
	let highlightReviewTitles = !urgentLogPriority && !highlightReviewDuplicates && hasTitleReview;
	let highlightReviewNoOcr = !urgentLogPriority && !highlightReviewDuplicates && !highlightReviewTitles && hasNoOcrReview;
	let hasLogDirectedCompletedWarning = snapshot.state == "completed"
		&& (errorsCount > 0 || pendingCount > 0 || duplicateBlocksCount > 0 || duplicateGroupsCount > 0 || driveDeleteBlockedCount > 0);
	let highlightOpenLog = urgentLogPriority
		|| (!highlightReviewDuplicates && !highlightReviewTitles && !highlightReviewNoOcr && hasLogDirectedCompletedWarning);
	if (statusState.reviewDuplicatesButton) {
		statusState.reviewDuplicatesButton.hidden = !hasDuplicateReview;
		statusState.reviewDuplicatesButton.disabled = false;
		setButtonHighlighted(statusState.reviewDuplicatesButton, highlightReviewDuplicates);
	}
	if (statusState.reviewTitlesButton) {
		statusState.reviewTitlesButton.hidden = !hasTitleReview;
		statusState.reviewTitlesButton.disabled = false;
		setButtonHighlighted(statusState.reviewTitlesButton, highlightReviewTitles);
	}
	if (statusState.reviewNoOcrButton) {
		statusState.reviewNoOcrButton.hidden = !hasNoOcrReview;
		statusState.reviewNoOcrButton.disabled = false;
		setButtonHighlighted(statusState.reviewNoOcrButton, highlightReviewNoOcr);
	}
	if (statusState.openLogButton) {
		statusState.openLogButton.disabled = false;
		setButtonHighlighted(statusState.openLogButton, highlightOpenLog);
	}

	let politeMessage = "";
	let alertMessage = "";
	if (failed) {
		alertMessage = snapshot.lastError
			? titleText + ". " + t("alert.last_error", { error: snapshot.lastError })
			: titleText + ". " + stageText;
	}
	else {
		let politeParts = [titleText, stageText, progressText];
		if (completedWarning && !snapshot.lastError && !stale) {
			politeParts.push(
				completedWarning.title + ": " + completedWarning.helper.replace(/\n+/g, " ")
			);
		}
		politeMessage = unavailable
			? titleText + ". " + stageText
			: politeParts.filter(Boolean).join(". ");
		if (!unavailable && snapshot.lastError) {
			alertMessage = t("alert.last_error", { error: snapshot.lastError });
		}
		else if (stale) {
			alertMessage = titleText + ". " + t("alert.stale_title");
		}
	}
	if (activeNotice) {
		alertMessage = [resolvedNotice.title, resolvedNotice.helper].filter(Boolean).join(" ");
	}
	statusState.lastPoliteAnnouncement = updateLiveRegion(
		statusState.statusLiveRegion,
		statusState.lastPoliteAnnouncement,
		politeMessage
	);
	statusState.lastAlertAnnouncement = updateLiveRegion(
		statusState.alertLiveRegion,
		statusState.lastAlertAnnouncement,
		alertMessage
	);
	return true;
}

function isStatusDocumentHidden(statusState) {
	let doc = statusState && statusState.window && statusState.window.document;
	return Boolean(doc && doc.hidden === true);
}

function pauseStatusPolling(statusState) {
	if (!statusState) {
		return;
	}
	if (statusState.timer && statusState.window && typeof statusState.window.clearInterval == "function") {
		statusState.window.clearInterval(statusState.timer);
	}
	statusState.timer = null;
	statusState.pollIntervalMs = null;
}

function scheduleStatusPolling(statusState, intervalMs) {
	if (!statusState || statusState.stopped || !statusState.window || typeof statusState.window.setInterval != "function") {
		return;
	}
	if (isStatusDocumentHidden(statusState)) {
		pauseStatusPolling(statusState);
		return;
	}
	if (statusState.timer && statusState.pollIntervalMs === intervalMs) {
		return;
	}
	if (statusState.timer && typeof statusState.window.clearInterval == "function") {
		statusState.window.clearInterval(statusState.timer);
	}
	statusState.pollIntervalMs = intervalMs;
	statusState.timer = statusState.window.setInterval(
		() => refreshStatusWindow(statusState),
		intervalMs
	);
}

function updateStatusPollingInterval(statusState, snapshot, changed, options = {}) {
	if (!statusState || statusState.stopped) {
		return;
	}
	if (isStatusDocumentHidden(statusState)) {
		pauseStatusPolling(statusState);
		return;
	}
	let manual = Boolean(options && options.manual);
	let activeNotice = getActiveTransientNotice(statusState);
	let isIdleState = !snapshot
		|| snapshot.state == "completed"
		|| snapshot.state == "failed"
		|| snapshot.state == "unavailable";
	if (manual || (snapshot && snapshot.state == "running") || activeNotice) {
		scheduleStatusPolling(statusState, STATUS_POLL_INTERVAL_MS);
	}
	else if (isIdleState && !changed) {
		scheduleStatusPolling(statusState, STATUS_IDLE_POLL_INTERVAL_MS);
	}
	else {
		scheduleStatusPolling(statusState, STATUS_POLL_INTERVAL_MS);
	}
}

async function refreshStatusWindow(statusState, options = {}) {
	if (!statusState.title || statusState.refreshing) {
		return;
	}
	let manual = Boolean(options && options.manual);
	if (!manual && isStatusDocumentHidden(statusState)) {
		pauseStatusPolling(statusState);
		return;
	}
	if (!statusState.snapshotCache || typeof statusState.snapshotCache != "object") {
		statusState.snapshotCache = { raw: null, snapshot: null };
	}
	if (manual) {
		scheduleStatusPolling(statusState, STATUS_POLL_INTERVAL_MS);
	}
	statusState.refreshing = true;
	if (manual && statusState.refreshButton) {
		statusState.refreshButton.textContent = t("btn.refresh_busy");
		if (typeof statusState.refreshButton.setAttribute == "function") {
			statusState.refreshButton.setAttribute("aria-disabled", "true");
			statusState.refreshButton.setAttribute("aria-busy", "true");
		}
	}
	try {
		let snapshot = await readSyncStatusSnapshot(statusState.snapshotCache);
		let nowMs = Date.now();
		let changed = renderStatusWindow(statusState, snapshot, nowMs);
		updateStatusPollingInterval(statusState, snapshot, changed, { manual, nowMs });
		if (manual && statusState.statusLiveRegion) {
			statusState.statusLiveRegion.textContent = t("status.refreshed");
		}
	}
	finally {
		if (manual && statusState.refreshButton) {
			statusState.refreshButton.textContent = t("btn.refresh");
			if (typeof statusState.refreshButton.removeAttribute == "function") {
				statusState.refreshButton.removeAttribute("aria-disabled");
				statusState.refreshButton.removeAttribute("aria-busy");
			}
		}
		statusState.refreshing = false;
	}
}

function stopStatusPolling(statusState) {
	if (!statusState) {
		return;
	}
	statusState.stopped = true;
	pauseStatusPolling(statusState);
	if (statusState.visibilityListener) {
		let doc = statusState.window && statusState.window.document;
		if (doc && typeof doc.removeEventListener == "function") {
			doc.removeEventListener("visibilitychange", statusState.visibilityListener);
		}
		statusState.visibilityListener = null;
	}
}

function applyStatusWindowLocale(statusState) {
	if (!statusState || !statusState.window || !statusState.window.document) {
		return;
	}
	let doc = statusState.window.document;
	let locale = getPreferredLocale();
	if (doc.documentElement) {
		doc.documentElement.lang = locale;
	}
	doc.title = t("window.title");
	let metricKeyMap = {
		added: "metric.added",
		existing: "metric.existing",
		driveDeletedTrashed: "metric.drive_deleted_trashed",
		pending: "metric.pending",
		pendingImports: "metric.pending_imports",
		errors: "metric.errors",
		driveDeleteBlocked: "metric.drive_delete_blocked",
		duplicateBlocks: "metric.duplicate_blocks",
		duplicateReview: "metric.duplicate_review",
		duplicateGroups: "metric.duplicate_groups",
		titleReview: "metric.title_review",
		noOcr: "metric.no_ocr",
	};
	if (statusState.metrics) {
		for (let [metricName, i18nKey] of Object.entries(metricKeyMap)) {
			let valueEl = statusState.metrics[metricName];
			let container = valueEl && valueEl.parentNode;
			let labelEl = container && container.firstChild;
			if (labelEl) {
				labelEl.textContent = t(i18nKey) + ": ";
			}
		}
	}
	if (statusState.alertDismissButton && typeof statusState.alertDismissButton.setAttribute == "function") {
		statusState.alertDismissButton.setAttribute("aria-label", t("btn.dismiss_alert"));
	}
	if (statusState.readonlyNote) {
		statusState.readonlyNote.textContent = t("readonly.note");
	}
	if (statusState.openLogButton) {
		statusState.openLogButton.textContent = t("btn.open_log");
	}
	if (statusState.reviewDuplicatesButton) {
		statusState.reviewDuplicatesButton.textContent = t("btn.review_duplicates");
	}
	if (statusState.reviewTitlesButton) {
		statusState.reviewTitlesButton.textContent = t("btn.review_titles");
	}
	if (statusState.reviewNoOcrButton) {
		statusState.reviewNoOcrButton.textContent = t("btn.review_no_ocr");
	}
	if (statusState.refreshButton) {
		statusState.refreshButton.textContent = statusState.refreshing
			? t("btn.refresh_busy")
			: t("btn.refresh");
	}
	if (statusState.closeButton) {
		statusState.closeButton.textContent = t("btn.close");
	}
	if (statusState.langToggleButton) {
		statusState.langToggleButton.textContent = t("lang.toggle_label");
		if (typeof statusState.langToggleButton.setAttribute == "function") {
			statusState.langToggleButton.setAttribute("aria-label", t("lang.toggle_aria"));
			statusState.langToggleButton.setAttribute("data-locale", locale);
		}
	}
	statusState.lastRenderKey = null;
	if (!statusState.lastSnapshot) {
		let activeNotice = getActiveTransientNotice(statusState);
		if (activeNotice) {
			renderTransientNoticeWithoutSnapshot(statusState, activeNotice);
		}
	}
}

function buildStatusWindow(statusState) {
	let doc = statusState.window.document;
	let body = doc.body;
	if (!body) {
		throw new Error("Status window is missing document body.");
	}
	let activeLocale = getPreferredLocale();
	if (doc.documentElement) {
		doc.documentElement.lang = activeLocale;
	}
	doc.title = t("window.title");
	while (body.firstChild) {
		body.firstChild.remove();
	}
	let styleHost = doc.head || body;
	if (typeof doc.getElementById == "function") {
		let existingStyle = doc.getElementById(STATUS_STYLE_ID);
		if (existingStyle && typeof existingStyle.remove == "function") {
			existingStyle.remove();
		}
	}
	let styleElement = doc.createElement("style");
	styleElement.id = STATUS_STYLE_ID;
	styleElement.textContent = getStatusWindowStyles();
	styleHost.appendChild(styleElement);

	let main = appendStatusElement(doc, body, "main", "", "status-main");
	statusState.main = main;
	let header = appendStatusElement(doc, main, "header", "", "status-header");
	let headerTop = appendStatusElement(doc, header, "div", "", "status-header-top");
	statusState.title = appendStatusElement(doc, headerTop, "h1", "", "status-title");
	statusState.title.id = STATUS_TITLE_ID;
	statusState.langToggleButton = appendStatusElement(
		doc,
		headerTop,
		"button",
		t("lang.toggle_label"),
		"status-btn status-lang-toggle"
	);
	statusState.langToggleButton.type = "button";
	if (typeof statusState.langToggleButton.setAttribute == "function") {
		statusState.langToggleButton.setAttribute("aria-label", t("lang.toggle_aria"));
		statusState.langToggleButton.setAttribute("data-locale", activeLocale);
	}
	statusState.langToggleButton.addEventListener("click", () => {
		let nextLocale = getPreferredLocale() === "en" ? "pt-BR" : "en";
		setPreferredLocale(nextLocale);
		if (!STATUS_WINDOWS.has(statusState.window)) {
			applyStatusWindowLocale(statusState);
			if (statusState.lastSnapshot) {
				renderStatusWindow(statusState, statusState.lastSnapshot, Date.now());
			}
		}
	});
	if (typeof main.setAttribute == "function") {
		main.setAttribute("tabindex", "0");
		main.setAttribute("aria-labelledby", statusState.title.id);
	}
	statusState.stage = appendStatusElement(doc, header, "p", "", "status-stage");

	statusState.progressSection = appendStatusElement(doc, main, "section", "", "status-progress-section");
	statusState.progress = appendStatusElement(doc, statusState.progressSection, "progress", "", "status-progress");
	statusState.progress.max = 100;
	statusState.progress.value = 0;
	statusState.progressLabel = appendStatusElement(doc, statusState.progressSection, "p", "", "status-progress-label");
	statusState.progressLabel.id = STATUS_PROGRESS_LABEL_ID;
	if (typeof statusState.progress.setAttribute == "function") {
		statusState.progress.setAttribute("aria-labelledby", statusState.progressLabel.id);
	}

	statusState.summarySection = appendStatusElement(doc, main, "section", "", "status-summary");
	let rowPrimary = appendStatusElement(doc, statusState.summarySection, "div", "", "status-summary-row");
	let rowSecondary = appendStatusElement(doc, statusState.summarySection, "div", "", "status-summary-row");
	rowSecondary.hidden = true;
	statusState.summaryRowPrimary = rowPrimary;
	statusState.summaryRowSecondary = rowSecondary;
	statusState.metrics = {
		added: appendStatusMetric(doc, rowPrimary, t("metric.added")),
		existing: appendStatusMetric(doc, rowPrimary, t("metric.existing")),
		driveDeletedTrashed: appendStatusMetric(doc, rowPrimary, t("metric.drive_deleted_trashed")),
		pending: appendStatusMetric(doc, rowPrimary, t("metric.pending")),
		pendingImports: appendStatusMetric(doc, rowPrimary, t("metric.pending_imports")),
		errors: appendStatusMetric(doc, rowSecondary, t("metric.errors")),
		driveDeleteBlocked: appendStatusMetric(doc, rowSecondary, t("metric.drive_delete_blocked")),
		duplicateBlocks: appendStatusMetric(doc, rowSecondary, t("metric.duplicate_blocks")),
		duplicateReview: appendStatusMetric(doc, rowSecondary, t("metric.duplicate_review")),
		duplicateGroups: appendStatusMetric(doc, rowSecondary, t("metric.duplicate_groups")),
		titleReview: appendStatusMetric(doc, rowSecondary, t("metric.title_review")),
		noOcr: appendStatusMetric(doc, rowSecondary, t("metric.no_ocr")),
	};
	for (let key of [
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
	]) {
		setMetricVisible(statusState.metrics[key], false);
	}

	statusState.alertBox = appendStatusElement(doc, main, "div", "", "status-alert is-error");
	statusState.alertBox.hidden = true;
	let alertContent = appendStatusElement(doc, statusState.alertBox, "div", "", "status-alert-content");
	statusState.alertTitle = appendStatusElement(doc, alertContent, "p", "", "status-alert-title");
	statusState.alertHelper = appendStatusElement(doc, alertContent, "p", "", "status-alert-helper");
	statusState.alertDismissButton = appendStatusElement(doc, statusState.alertBox, "button", "\u00d7", "status-alert-dismiss");
	statusState.alertDismissButton.type = "button";
	statusState.alertDismissButton.hidden = true;
	if (typeof statusState.alertDismissButton.setAttribute == "function") {
		statusState.alertDismissButton.setAttribute("aria-label", t("btn.dismiss_alert"));
	}
	statusState.alertDismissButton.addEventListener("click", () => {
		dismissTransientNotice(statusState, Date.now());
	});

	statusState.readonlyNote = appendStatusElement(
		doc,
		main,
		"p",
		t("readonly.note"),
		"status-readonly-note"
	);
	statusState.readonlyNote.hidden = true;

	statusState.updated = appendStatusElement(doc, main, "p", "", "status-updated");

	statusState.statusLiveRegion = appendStatusElement(doc, main, "div");
	if (typeof statusState.statusLiveRegion.setAttribute == "function") {
		statusState.statusLiveRegion.setAttribute("role", "status");
		statusState.statusLiveRegion.setAttribute("aria-live", "polite");
		statusState.statusLiveRegion.setAttribute("aria-atomic", "true");
	}
	statusState.statusLiveRegion.style.cssText = VISUALLY_HIDDEN_STYLE;

	statusState.alertLiveRegion = appendStatusElement(doc, main, "div");
	if (typeof statusState.alertLiveRegion.setAttribute == "function") {
		statusState.alertLiveRegion.setAttribute("role", "alert");
		statusState.alertLiveRegion.setAttribute("aria-live", "assertive");
		statusState.alertLiveRegion.setAttribute("aria-atomic", "true");
	}
	statusState.alertLiveRegion.style.cssText = VISUALLY_HIDDEN_STYLE;
	statusState.lastPoliteAnnouncement = "";
	statusState.lastAlertAnnouncement = "";
	statusState.transientNotice = null;
	statusState.lastNoticeTriggerButton = null;
	statusState.reviewingDuplicates = false;
	statusState.reviewingTitles = false;
	statusState.reviewingNoOcr = false;
	statusState.lastSnapshot = null;
	statusState.lastRenderKey = null;
	statusState.snapshotCache = { raw: null, snapshot: null };
	statusState.pollIntervalMs = null;
	statusState.stopped = false;
	if (statusState.visibilityListener && typeof doc.removeEventListener == "function") {
		doc.removeEventListener("visibilitychange", statusState.visibilityListener);
		statusState.visibilityListener = null;
	}

	let footer = appendStatusElement(doc, body, "footer", "", "status-footer");
	let footerLeft = appendStatusElement(doc, footer, "div", "", "status-footer-left");
	statusState.openLogButton = appendStatusElement(doc, footerLeft, "button", t("btn.open_log"), "status-btn");
	statusState.openLogButton.type = "button";
	statusState.openLogButton.addEventListener("click", () => {
		let outcome = openSyncLog();
		let nowMs = Date.now();
		if (!outcome.ok) {
			showTransientNotice(
				statusState,
				{
					tone: "warning",
					titleKey: "notice.log_unavailable_title",
					title: t("notice.log_unavailable_title"),
					helperKey: "notice.log_unavailable_helper",
					helper: t("notice.log_unavailable_helper"),
				},
				statusState.openLogButton,
				nowMs
			);
		}
		else if (statusState.transientNotice) {
			statusState.lastNoticeTriggerButton = null;
			setTransientNotice(statusState, null);
			if (statusState.lastSnapshot) {
				renderStatusWindow(statusState, statusState.lastSnapshot, nowMs);
			}
			else {
				clearAlertBoxWithoutSnapshot(statusState);
			}
		}
	});

	statusState.reviewDuplicatesButton = appendStatusElement(doc, footerLeft, "button", t("btn.review_duplicates"), "status-btn");
	statusState.reviewDuplicatesButton.type = "button";
	statusState.reviewDuplicatesButton.hidden = true;
	statusState.reviewDuplicatesButton.addEventListener("click", async () => {
		await handleTaggedReviewButtonClick(statusState, {
			busyKey: "reviewingDuplicates",
			tagName: REVIEW_DUPLICATE_TAG,
			notFoundTitleKey: "notice.review_duplicates_not_found",
			notFoundTitle: t("notice.review_duplicates_not_found"),
			unavailableTitleKey: "notice.review_duplicates_unavailable",
			unavailableTitle: t("notice.review_duplicates_unavailable"),
			reviewPurposeKey: "notice.review_duplicates_purpose",
			reviewPurpose: t("notice.review_duplicates_purpose"),
			triggerButton: statusState.reviewDuplicatesButton,
		});
	});

	statusState.reviewTitlesButton = appendStatusElement(doc, footerLeft, "button", t("btn.review_titles"), "status-btn");
	statusState.reviewTitlesButton.type = "button";
	statusState.reviewTitlesButton.hidden = true;
	statusState.reviewTitlesButton.addEventListener("click", async () => {
		await handleTaggedReviewButtonClick(statusState, {
			busyKey: "reviewingTitles",
			tagName: REVIEW_TITLE_TAG,
			notFoundTitleKey: "notice.review_titles_not_found",
			notFoundTitle: t("notice.review_titles_not_found"),
			unavailableTitleKey: "notice.review_titles_unavailable",
			unavailableTitle: t("notice.review_titles_unavailable"),
			reviewPurposeKey: "notice.review_titles_purpose",
			reviewPurpose: t("notice.review_titles_purpose"),
			triggerButton: statusState.reviewTitlesButton,
		});
	});

	statusState.reviewNoOcrButton = appendStatusElement(doc, footerLeft, "button", t("btn.review_no_ocr"), "status-btn");
	statusState.reviewNoOcrButton.type = "button";
	statusState.reviewNoOcrButton.hidden = true;
	statusState.reviewNoOcrButton.addEventListener("click", async () => {
		await handleTaggedReviewButtonClick(statusState, {
			busyKey: "reviewingNoOcr",
			tagName: NO_OCR_TAG,
			notFoundTitleKey: "notice.review_no_ocr_not_found",
			notFoundTitle: t("notice.review_no_ocr_not_found"),
			unavailableTitleKey: "notice.review_no_ocr_unavailable",
			unavailableTitle: t("notice.review_no_ocr_unavailable"),
			reviewPurposeKey: "notice.review_no_ocr_purpose",
			reviewPurpose: t("notice.review_no_ocr_purpose"),
			triggerButton: statusState.reviewNoOcrButton,
		});
	});

	statusState.refreshButton = appendStatusElement(doc, footerLeft, "button", t("btn.refresh"), "status-btn");
	statusState.refreshButton.type = "button";
	statusState.refreshButton.addEventListener("click", () => {
		refreshStatusWindow(statusState, { manual: true });
	});

	statusState.closeButton = appendStatusElement(doc, footer, "button", t("btn.close"), "status-btn");
	statusState.closeButton.type = "button";
	statusState.closeButton.addEventListener("click", () => statusState.window.close());
	if (typeof doc.addEventListener == "function") {
		statusState.visibilityListener = () => {
			if (isStatusDocumentHidden(statusState)) {
				pauseStatusPolling(statusState);
			}
			else if (!statusState.stopped) {
				scheduleStatusPolling(statusState, STATUS_POLL_INTERVAL_MS);
				refreshStatusWindow(statusState);
			}
		};
		doc.addEventListener("visibilitychange", statusState.visibilityListener);
	}
	refreshStatusWindow(statusState);
	scheduleStatusPolling(statusState, STATUS_POLL_INTERVAL_MS);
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
				"chrome,dialog=no,resizable,scrollbars=yes,centerscreen,width=560,height=430"
			),
			timer: null,
			pollIntervalMs: null,
			visibilityListener: null,
			stopped: false,
			refreshing: false,
			transientNotice: null,
			lastSnapshot: null,
			lastRenderKey: null,
			snapshotCache: { raw: null, snapshot: null },
		};
		STATUS_WINDOWS.set(win, statusState);
		let setup = () => {
			try {
				buildStatusWindow(statusState);
			}
			catch (error) {
				Zotero.logError(error);
				log("failed to render status window: " + (error && error.message ? error.message : error));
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
		log("failed to open status window: " + (error && error.message ? error.message : error));
	}
}

function installStatusMenu(win) {
	let doc = win.document;
	if (doc.getElementById(STATUS_MENU_ID)) {
		return;
	}
	let toolsPopup = doc.getElementById("menu_ToolsPopup");
	if (!toolsPopup) {
		log("Tools menu not found; status item not installed.");
		return;
	}
	let item = createXULElement(doc, "menuitem");
	item.id = STATUS_MENU_ID;
	item.setAttribute("label", t("menu.status"));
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

function registerEndpoint(path, options, handler) {
	let Endpoint = Zotero.Server.Endpoints[path] = function () {};
	let proto = {
		supportedMethods: options.supportedMethods,
		init: async function (requestData) {
			let response = null;
			let sendResponseCallback = (status, contentType, body) => {
				response = [status, contentType, body];
			};
			try {
				if (!(await guardRequest(requestData, sendResponseCallback, { requireJson: Boolean(options.requireJson) }))) {
					return response || [403, "application/json", JSON.stringify({ error: "Forbidden" })];
				}
				let result = await handler(requestData);
				respondJSON(sendResponseCallback, 200, result);
			}
			catch (e) {
				let status = (e && (e.statusCode || e.status)) || 500;
				if (status >= 500) {
					Zotero.logError(e);
				}
				respondJSON(sendResponseCallback, status, {
					error: e && e.message ? e.message : String(e),
				});
			}
			return response || [500, "application/json", JSON.stringify({ error: "Empty response" })];
		}
	};
	if (options.supportedDataTypes) {
		proto.supportedDataTypes = options.supportedDataTypes;
	}
	Endpoint.prototype = proto;
}

function installEndpoints() {
	var pingPath = "/zoteroSyncRecognize/ping";
	var recognizePath = "/zoteroSyncRecognize/recognize";
	var importPath = "/zoteroSyncRecognize/import";
	var discardPath = "/zoteroSyncRecognize/discard";

	registerEndpoint(
		pingPath,
		{ supportedMethods: ["GET", "POST"], requireJson: false },
		() => ({ ok: true, plugin: "zotero-sync-recognizer" })
	);

	registerEndpoint(
		recognizePath,
		{ supportedMethods: ["POST"], supportedDataTypes: ["application/json"], requireJson: true },
		async (postData) => {
			let payload = parsePayload(postData);
			let libraryID = payload.libraryID || Zotero.Libraries.userLibraryID;
			let autoRecognize = payload.autoRecognize !== false;
			let itemKeys = Array.isArray(payload.itemKeys) ? payload.itemKeys : [];
			if (payload.reRecognize === true) {
				return reRecognizeFallbackAttachments(libraryID, itemKeys, autoRecognize);
			}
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

			let originalMetaByKey = captureOriginalAttachmentMetaMap(items);
			if (autoRecognize && items.length) {
				await Zotero.RecognizeDocument.recognizeItems(items);
			}

			let createdParents = await postRecognizeFallback(libraryID, items, originalMetaByKey);
			return {
				requested: itemKeys.length,
				processed: items.length,
				fallbackParents: createdParents.length,
				skipped: skipped.length,
				details: skipped,
				createdParents,
			};
		}
	);

	registerEndpoint(
		importPath,
		{ supportedMethods: ["POST"], supportedDataTypes: ["application/json"], requireJson: true },
		async (postData) => {
			let payload = parsePayload(postData);
			return importAttachment(payload);
		}
	);

	registerEndpoint(
		discardPath,
		{ supportedMethods: ["POST"], supportedDataTypes: ["application/json"], requireJson: true },
		async (postData) => discardStandaloneAttachment(parsePayload(postData))
	);

	ENDPOINTS = [pingPath, recognizePath, importPath, discardPath];
}

function removeEndpoints() {
	for (let path of ENDPOINTS) {
		delete Zotero.Server.Endpoints[path];
	}
	ENDPOINTS = [];
}


function install() {}

function startup(data) {
	if (data && data.rootURI) {
		loadBundledLocales(data.rootURI).catch(e => {
			if (typeof Zotero != "undefined" && Zotero && typeof Zotero.logError == "function") {
				Zotero.logError(e);
			}
		});
	}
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
