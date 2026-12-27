# zotero_sync_webdav

[![English](https://img.shields.io/badge/lang-English-blue.svg)](README.md)
![Português (Brasil)](https://img.shields.io/badge/lang-Portugu%C3%AAs%20(Brasil)-green.svg)
[![CI](https://img.shields.io/github/actions/workflow/status/luascfl/zotero_sync_webdav/tests.yml?branch=main&label=CI)](https://github.com/luascfl/zotero_sync_webdav/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Automação em Python para Linux que mantém três sistemas sincronizados: sua biblioteca do **Zotero** (via API do Zotero e armazenamento local do Zotero Desktop), sua pasta de PDFs no **Google Drive** (montada via `rclone` ou outra pasta sincronizada) e seu cofre do **Obsidian** (apontando para a mesma pasta).

## Sumário

- [Arquitetura](#arquitetura)
- [Pré-requisitos](#pré-requisitos)
- [Instalação](#instalação)
- [Configuração Rápida com `bootstrap` Interativo](#configuração-rápida-com-bootstrap-interativo)
- [Plugin do Zotero Desktop (`zotero-sync-recognizer.xpi`)](#plugin-do-zotero-desktop-zotero-sync-recognizerxpi)
- [Idioma (Inglês por Padrão / Alternância para Português)](#idioma-inglês-por-padrão--alternância-para-português)
- [Exemplos Comuns de Uso](#exemplos-comuns-de-uso)
- [Documentação de Referência](#documentação-de-referência)
- [Logs e Solução de Problemas](#logs-e-solução-de-problemas)
- [Contexto do Stitch Loop](#contexto-do-stitch-loop)
- [Testes e Verificação](#testes-e-verificação)
- [Como Contribuir](#como-contribuir)
- [Licença](#licença)

---

## Arquitetura

O Zotero Sync separa o armazenamento de anexos em dois canais por design, garantindo abertura rápida de PDFs no Zotero:

```mermaid
flowchart LR
  Z["Zotero Desktop<br/>~/Zotero (dados & storage/)"]
  K["Koofr WebDAV<br/>/dav/Koofr/zotero"]
  G["Google Drive<br/>zoterodb"]
  O["Obsidian<br/>cofre = zoterodb"]
  S["zotero_sync_webdav.py"]
  Z -- "sincronização nativa do Zotero" --> K
  S -- "API do Zotero" --> Z
  S -- "montagem rclone" --> G
  O --- G
  S -- "cópia local e reconhecedor" --> Z
```

| Canal | Usado por | Papel |
|---|---|---|
| WebDAV (ex.: Koofr `/dav/Koofr/zotero`) | Zotero Desktop nativamente | Entrega PDFs completos ao Zotero sem streaming FUSE para leitura rápida. |
| Google Drive / Pasta Sincronizada (`zoterodb`) | `zotero_sync_webdav.py` e Obsidian | Hierarquia de pastas espelhando coleções de PDFs, notas Markdown e backup. |

- **Sincronização bidirecional de pastas e coleções**: A identidade das coleções é rastreada pela chave da coleção do Zotero em `.zotero_folders.json` na raiz do cofre. Renomeações e movimentações propagam nos dois sentidos; pastas ou coleções vazias são limpas com salvaguardas (verificação de montagem, limite de 14 dias de idade do ledger, máximo de 10 remoções por execução e simulação via `ZOTERO_FOLDER_SYNC_DRY_RUN=1`).
- **Segurança de dados**: Duplicatas e PDFs removidos vão para uma quarentena local verificada por hash (`~/.cache/zotero_sync_webdav/quarantine`, mantida por 30 dias), e itens removidos do Zotero vão para a lixeira interna do aplicativo. O sincronizador gerencia apenas arquivos `.pdf` e ignora notas `.md` e a pasta `.obsidian/`.

---

## Pré-requisitos

- **Sistema operacional**: Linux com `systemd --user` (o `bootstrap` interativo também suporta caminhos padrão de macOS e Windows)
- **Python**: Python **3.12** (testado no CI com Python 3.12)
- **Ferramentas de sistema obrigatórias**:
  - `pdftotext` (`poppler-utils`) — extrai prévias de texto de PDFs para inspeção e reparo de títulos
  - **Zotero Desktop** — necessário para importação local de PDFs e reconhecimento automático de metadados
- **Ferramentas de sistema opcionais**:
  - `rclone` — auxiliar opcional caso você monte o Google Drive ou WebDAV via FUSE

No Debian/Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-pip poppler-utils
# Opcional, caso monte o Google Drive com rclone:
sudo apt install rclone
```

Instale o Zotero Desktop em <https://www.zotero.org/download/> e garanta que `zotero` esteja no seu `PATH` (por exemplo, criando um link simbólico em `~/.local/bin/zotero` ou definindo `ZOTERO_DESKTOP_BINARY`).

---

## Instalação

1. Clone o repositório e instale as dependências Python fixadas:

   ```bash
   git clone https://github.com/luascfl/zotero_sync_webdav.git
   cd zotero_sync_webdav
   python3 -m pip install -r requirements.txt
   ```

   Para linting local e execução da suíte de verificação, instale também as dependências de desenvolvimento:

   ```bash
   python3 -m pip install -r requirements-dev.txt
   ```

2. *(Opcional)* Se você utiliza `rclone` para montar o Google Drive, configure seu remoto com `rclone config`.

---

## Configuração Rápida com `bootstrap` Interativo

Execute o assistente de configuração interativo:

```bash
python3 zotero_sync_webdav.py bootstrap
# Execute novamente depois para atualizar campos preservando o restante:
python3 zotero_sync_webdav.py bootstrap --reconfigure
```

O `bootstrap` percorre a configuração de forma segura e idempotente:

1. **Dependências de sistema**: verifica as ferramentas obrigatórias (`python3`, `pdftotext`, `zotero`) e informa a disponibilidade opcional do `rclone`.
2. **Dependências Python**: verifica `pyzotero`, `python-dotenv` e `tqdm`.
3. **Pasta de destino e unidade de montagem opcional**: se `ZOTERO_MOUNT_UNIT` estiver configurada em um host com `systemd --user`, verifica se essa unidade está ativa; também confirma se `ZOTERO_SYNC_TARGET_FOLDER` está acessível (ou adia a solicitação para o passo 4 caso ainda não esteja configurada).
4. **Configuração do Zotero (`zotero_sync.env`)**: procura um arquivo existente (`~/.config/zotero_sync_webdav/zotero_sync.env`, `./.env` ou `ZOTERO_ENV_FILE`). Se não houver nenhum (ou se `--reconfigure` for passado), solicita `ZOTERO_LIBRARY_ID`, `ZOTERO_API_KEY` (mascarada), `ZOTERO_SYNC_TARGET_FOLDER` e opcionalmente `ZOTERO_MOUNT_UNIT`, valida as credenciais na API do Zotero e grava `~/.config/zotero_sync_webdav/zotero_sync.env` com permissões `0600`.
5. **Verificação da API do Zotero**: valida a conectividade e oferece reparo imediato de credenciais se a autenticação falhar.
6. **Inicialização automática via systemd e status do plugin**: instala `~/.local/bin/run_zotero_sync.sh`, `zotero-sync.service`, `zotero-sync.timer` e `zotero-sync-watch.service` (ou exibe orientações de agendamento manual se `systemd --user` não estiver disponível), e exibe o status ao vivo do plugin reconhecedor do Zotero Desktop (`plugin-ping`).

Executar `bootstrap` novamente é seguro: ele pula etapas já válidas, preserva credenciais existentes e relata apenas itens pendentes. Em shells não interativos (`stdin` sem TTY), imprime os comandos exatos para concluir etapas pendentes sem travar em prompts.

### Configuração manual baseada em modelos (opcional)

```bash
# 1. Crie seu arquivo de credenciais (chmod 600)
mkdir -p ~/.config/zotero_sync_webdav
cp .env.example ~/.config/zotero_sync_webdav/zotero_sync.env
chmod 600 ~/.config/zotero_sync_webdav/zotero_sync.env
# Edite ~/.config/zotero_sync_webdav/zotero_sync.env com seu ID do Zotero, chave da API e pasta de destino

# 2. (Opcional) Caso monte o Google Drive com rclone + systemd --user, copie e adapte o modelo de referência:
mkdir -p ~/.config/systemd/user
cp templates/rclone-google-drive.service.example ~/.config/systemd/user/rclone-google-drive.service
systemctl --user daemon-reload
systemctl --user enable --now rclone-google-drive.service
# Depois defina ZOTERO_MOUNT_UNIT=rclone-google-drive.service em zotero_sync.env

# 3. Instale as unidades de inicialização automática do Zotero Sync
python3 zotero_sync_webdav.py setup-autostart
```

Nunca faça commit de arquivos `.env` reais ou chaves de API.

---

## Plugin do Zotero Desktop (`zotero-sync-recognizer.xpi`)

A importação de novos PDFs e o reconhecimento nativo de metadados do Zotero usam o plugin empacotado `zotero-sync-recognizer.xpi`.

1. Abra o **Zotero Desktop** → **Ferramentas → Plugins** (ou **Extensões**).
2. Clique no ícone de engrenagem (**⚙**) → **Instalar extensão a partir de um arquivo...** e selecione `zotero-sync-recognizer.xpi` na raiz do repositório.
3. Reinicie o Zotero Desktop e verifique a conectividade:

```bash
python3 zotero_sync_webdav.py plugin-ping
```

> **Nota de atualização única:** O ID do plugin é `zotero-sync-recognizer@luascfl.github.io`. Se você instalou uma versão anterior do XPI, remova o antigo **Zotero Sync Recognizer** no Zotero Desktop, reinstale `zotero-sync-recognizer.xpi` (ou execute `setup-autostart`) e reinicie o Zotero.

Se editar arquivos em `zotero_sync_recognizer/`, reconstrua o `.xpi` e valide o checksum:

```bash
python3 zotero_sync_webdav.py build-xpi
sha256sum -c zotero-sync-recognizer.xpi.sha256
```

---

## Idioma (Inglês por Padrão / Alternância para Português)

A saída da CLI, textos de ajuda, notificações da área de trabalho e a janela de status do Zotero Desktop usam **inglês (`en`)** por padrão e suportam **português (`pt` / `pt-BR`)**:

- **Flag de CLI** (maior precedência): passe `--lang en`, `--lang pt` ou `--lang pt-BR` (sem diferenciar maiúsculas/minúsculas) para `zotero_sync_webdav.py` ou `zotero_storage_quota_audit.py`.
- **Variável de ambiente**: defina `ZOTERO_LANG=pt` ou `ZOTERO_LANG=pt-BR` (padrão: `en`).
- **Plugin do Zotero Desktop**: clique no botão de alternância de idioma (`PT-BR` / `EN`) na janela **Zotero Sync Status**; a preferência é salva em `Zotero.Prefs` sob `extensions.zotero-sync-recognizer.language`.
- **Aliases em português retrocompatíveis**: `diagnostico`, `remove-duplicatas`, `duplicatas-relatorio`, `biblioteca-relatorio`, `explicar`, `eventos` (com `--codigo`, `--dias`, `--limite`, `--run ultimo`) e `reparar-titulos` continuam funcionando junto aos comandos canônicos em inglês.

---

## Exemplos Comuns de Uso

Executar `python3 zotero_sync_webdav.py` sem subcomando roda `sync`. Subcomandos que alteram dados usam `--dry-run` por padrão; passe `--apply` para aplicar mudanças.

```bash
python3 zotero_sync_webdav.py                             # sincronização principal
python3 zotero_sync_webdav.py bootstrap                   # configuração interativa
python3 zotero_sync_webdav.py plugin-ping                 # verificar plugin do Zotero Desktop
python3 zotero_sync_webdav.py diagnose                    # diagnóstico somente leitura (alias: diagnostico)
python3 zotero_sync_webdav.py duplicates-report           # relatório somente leitura de duplicatas (alias: duplicatas-relatorio)
python3 zotero_sync_webdav.py remove-duplicates --dry-run # simular limpeza de duplicatas (alias: remove-duplicatas)
python3 zotero_sync_webdav.py remove-duplicates --apply   # mover duplicatas para a lixeira do Zotero
python3 zotero_sync_webdav.py recover-orphans --dry-run   # simular recuperação de órfãos
python3 zotero_sync_webdav.py repair-titles --dry-run     # simular reparo de títulos (alias: reparar-titulos)
ZOTERO_FOLDER_SYNC_DRY_RUN=1 python3 zotero_sync_webdav.py sync
```

---

## Documentação de Referência

Para tabelas completas e detalhes operacionais, consulte **[`docs/REFERENCE.md`](docs/REFERENCE.md)**:

- Tabela completa com os 19 subcomandos da CLI e suas flags
- Todas as variáveis de ambiente `ZOTERO_*` e ordem de precedência do `.env`
- Níveis de severidade dos códigos de erro (`ZSW-AREA-NNN`) e consulta de eventos JSONL
- Configuração da GitHub Action semanal somente leitura de saúde da biblioteca (`.github/workflows/library-health.yml`)

---

## Logs e Solução de Problemas

Logs diários ficam em `~/.cache/zotero_sync_webdav/logs/zotero_sync_today.log`, junto aos eventos estruturados em JSONL (`events-YYYY-MM-DD.jsonl`). Inspecione códigos de erro (`ZSW-AREA-NNN`) e execuções recentes com:

```bash
python3 zotero_sync_webdav.py explain                     # listar catálogo completo de erros (alias: explicar)
python3 zotero_sync_webdav.py explain ZSW-HASH-001        # causa provável e remediação
python3 zotero_sync_webdav.py events --run latest         # todos os eventos da última execução (alias: eventos --run ultimo)
python3 zotero_sync_webdav.py events --code ZSW-HASH-001 --days 7
```

- **Pasta de destino ou montagem indisponível (`ZSW-SYS-002`)**: Verifique se `ZOTERO_SYNC_TARGET_FOLDER` está montada e acessível; se usar uma unidade opcional do systemd (`ZOTERO_MOUNT_UNIT`), inspecione com `systemctl --user status <unidade>`.
- **Falha no `plugin-ping` (HTTP 401 ou conexão recusada)**: Garanta que o Zotero Desktop esteja aberto com `zotero-sync-recognizer.xpi` habilitado, reinicie o Zotero para recarregar `~/.config/zotero_sync_webdav/plugin_auth_token` e execute `plugin-ping` novamente.
- **Dependências Python ou `pdftotext` ausentes**: Execute `python3 -m pip install -r requirements.txt` e `sudo apt install poppler-utils`.

---

## Contexto do Stitch Loop

Requer Node.js 20+ e `@google/stitch` (`npm install -g @google/stitch`). Ative o Loop com `stitch enable loop`; configure o workspace do projeto com `stitch config set workspace <workspace-id>`. A vinculação local `.stitch.json` é ignorada pelo Git.

O script de envio aceita um payload JSON na entrada padrão, valida-o primeiro no modo dry-run do Stitch e não envia nada a menos que `--send` seja especificado.

```bash
cat <<'JSON' | scripts/stitch-context.sh create
{"dataSource":"zotero_sync_webdav","description":"Descrição factual dos registros selecionados","data":{"records":[]}}
JSON
```

Para enviar após revisar a prévia, adicione `--send` após `create`. Para atualizar um contexto existente, use `scripts/stitch-context.sh edit <context-id> [--send]`. Para documentos locais, use `stitch upload file <path> --dry-run` antes de enviar. Não envie credenciais, chaves de API, tokens de acesso, PDFs privados ou registros identificáveis da biblioteca. Escolha o fluxo de dados e o escopo de privacidade antes de enviar.

## Testes e Verificação

Execute a suíte completa de verificação offline (o mesmo ponto de entrada usado por `.github/workflows/tests.yml` e `.githooks/pre-commit`):

```bash
./scripts/verify.sh
```

O `scripts/verify.sh` executa linting com `ruff`, verificação de sintaxe de scripts shell (`bash -n`), `py_compile`, `node --check` no script de bootstrap do plugin, `sha256sum -c zotero-sync-recognizer.xpi.sha256` e `python3 -m unittest discover -s tests` (isolado via `tests/test_000_isolation.py`, incluindo checagens de sincronismo da documentação).

---

## Como Contribuir

1. Faça um fork do repositório e crie uma branch a partir de `main`.
2. Instale as dependências de execução e desenvolvimento:
   ```bash
   python3 -m pip install -r requirements.txt -r requirements-dev.txt
   git config core.hooksPath .githooks
   ```
3. Faça suas alterações e atualize testes e documentação (`README.md`, `README.pt-BR.md`, `docs/REFERENCE.md`, `.env.example`) conforme necessário. Nunca faça commit de arquivos `.env` reais, chaves de API ou caminhos pessoais.
4. Se modificar arquivos em `zotero_sync_recognizer/`, reconstrua o pacote do plugin com `python3 zotero_sync_webdav.py build-xpi`.
5. Execute `./scripts/verify.sh` e confirme que todas as verificações passam antes de abrir um Pull Request.

---

## Licença

Este projeto é licenciado sob a Licença MIT — consulte [LICENSE](LICENSE) para mais detalhes.
