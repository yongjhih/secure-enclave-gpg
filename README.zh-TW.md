# secure-enclave-gpg (`se-gpg`)

[English](README.md) | [繁體中文](README.zh-TW.md) | [線上文件 (GitHub Pages)](https://yongjhih.github.io/secure-enclave-gpg/) | [覆蓋率報告 (covpages)](https://yongjhih.github.io/secure-enclave-gpg/covpages/)

[![Coverage](https://yongjhih.github.io/secure-enclave-gpg/covpages/badge.svg)](https://yongjhih.github.io/secure-enclave-gpg/covpages/)
[![Devcontainer](https://img.shields.io/badge/devcontainer-ready-blue.svg)](.devcontainer/README.md)
[![Docker](https://img.shields.io/badge/docker--wrapper-ready-informational.svg)](docs/DOCKER.md)

**基於 macOS Apple Secure Enclave（ECDSA NIST P-256）的真正 OpenPGP (GPG) Git 簽章工具：私鑰永不離開硬體晶片、內建嚴格 5 分鐘免重複驗證視窗，超時自動以 Touch ID / WebAuthn Passkey 重新激活。**

- **私鑰真正存於 Apple Secure Enclave**：私鑰直接在硬體安全晶片內產生且**無法匯出**，磁碟上僅保存由 Secure Enclave 硬體 UID 加密的不透明 blob（`~/.se-gpg/key.se`，權限 `0600`）。
- **100% 標準 OpenPGP 格式（RFC 4880 + RFC 6637）**：產出標準 v4 ECDSA NIST P-256 公鑰與 detached 簽章，原生相容 `gpg --verify`、`git verify-commit` 與 GitHub **Verified** 綠勾徽章。
- **嚴格 ≤ 5 分鐘硬體視窗**：激活後在視窗時間內（硬性上限 `300` 秒，對齊 macOS `LATouchIDAuthenticationMaximumAllowableReuseDuration`）`git commit` 自動簽章免打斷；超時或執行 `se-gpg lock` 立即呼叫 `LAContext.invalidate()` 上鎖。
- **雙重支援 Touch ID 與 WebAuthn / FIDO2 Passkey**：原生整合 macOS Touch ID / Apple Watch / 系統密碼，並內建零外部依賴的 WebAuthn Passkey 驗證（支援 iCloud Keychain、1Password、Touch ID WebAuthn、YubiKey），**無需付費 Apple Developer 憑證**即可編譯使用。

---

## 應用場景

### 1. AI Coding Agent 與自動化工作流的安全護欄
使用 AI 開發助手（如 Antigravity、Claude Code、Codex）或自動化腳本協助整理程式碼時，你既希望它們能順利送出已簽章的 commit，又不想把沒有保護的 GPG 私鑰長期留在背景裡。用 `se-gpg` 在你親自監督時透過 Passkey / Touch ID 激活 5 分鐘視窗，時間一到自動上鎖，杜絕背景程式在未經同意下偷偷簽章。

### 2. 高頻本地開發（`git rebase`、多筆連續 Commit）
若每做一筆 commit 都要碰一次 YubiKey 或按一次 Touch ID，做 `git rebase -i` 或拆 commit 會非常打斷節奏。`se-gpg` 只在第一筆 commit（或超時後）激活一次，接下來 5 分鐘內的連續 commit 與 rebase 全部自動簽章完成，兼顧安全與流暢度。

### 3. 企業資安合規與供應鏈防護（SOC 2 / SLSA）
許多企業與開源組織要求必須使用 **OpenPGP (GPG)** 簽章（而非 SSH 簽章），同時要求私鑰不得以檔案形式外洩。`se-gpg` 讓每一台 Apple Silicon Mac 直接變成 OpenPGP 硬體安全模組，免額外採購與攜帶硬體金鑰，也能拿滿 GitHub / GitLab Verified 驗證。

### 4. 彈性驗證策略：2FA 嚴格硬體模式 vs Passkey 獨立激活
- **`touchid` 模式（預設，嚴格硬體 ACL）**：Secure Enclave 金鑰內嵌 `[.privateKeyUsage, .userPresence]` 硬體限制。若搭配 `se-gpg config --prefer-auth passkey`，超時會執行 **2FA 雙因子激活（先驗 WebAuthn Passkey，再按一次 Touch ID）**。
- **`hybrid` 模式**：私鑰依然完全鎖在 Secure Enclave 無法匯出（`[.privateKeyUsage]`），本機 agent 允許你單獨用 **Touch ID** 或 **WebAuthn/FIDO2 Passkey（iCloud / 1Password / YubiKey）** 任一方式激活 5 分鐘視窗。

### 5. 開源維護者發版簽章（`git tag -s`）
保護 release tag 與 `main` 分支歷史。即使 `~/.se-gpg/key.se` 檔案被複製走，因為該 blob 綁定這台 Mac 的 Secure Enclave 硬體 UID 金鑰，在任何其他電腦上都無法解密或簽章。

### 6. 與既有 GPG 金鑰無痛共存
`se-gpg` 作為 Git 的 `gpg.program`，只處理屬於 Secure Enclave 金鑰的簽章請求；執行 `git verify-commit`、`git log --show-signature` 或指定其他既有的 RSA / Ed25519 GPG 金鑰時，會自動透明透傳給系統原本的 `gpg`。

---

## 架構流程

```text
git commit / git tag -s
   │  (--status-fd=2 -bsau <KEYID>)
   ▼
se-gpg CLI ──(--verify 或其他金鑰)──▶ 系統原生 gpg (/opt/homebrew/bin/gpg)
   │  (透過 ~/.se-gpg/agent.sock, 0600 + getpeereid UID 校驗)
   ▼
se-gpg agent（嚴格 ≤ 300 秒硬體視窗）
   ├─ 視窗有效內？ ────────────▶ 直接於 Apple Secure Enclave 內以 ECDSA P-256 簽章
   └─ 已鎖定 / 超過 5 分鐘？ ──▶ 觸發 Touch ID 及/或 WebAuthn Passkey 重新激活
                                  └─ 暫存 LAContext 最多 300 秒，到期立即 invalidate()
   ▼
標準 ASCII-armored OpenPGP v4 簽章 ──▶ git commit ──▶ GitHub Verified ✅
```

---

## 快速開始

### 1. 編譯與安裝（macOS 13+，具 Secure Enclave 之 Apple Silicon / T2 Mac）

```bash
git clone git@github.com:yongjhih/secure-enclave-gpg.git
cd secure-enclave-gpg
swift build -c release
mkdir -p ~/.local/bin
install -m 755 .build/release/se-gpg ~/.local/bin/se-gpg
```

確認 `~/.local/bin` 已在你的 `PATH` 中。

### 2. 初始化 Secure Enclave GPG 金鑰並自動設定 Git

```bash
# 預設嚴格硬體 .userPresence 模式（最長 300 秒 / 5 分鐘）
se-gpg init --setup-git

# 或使用 hybrid 模式（超時後可單獨用 Touch ID 或 Passkey 激活）
se-gpg init --auth-mode hybrid --setup-git
```

### 3. 上傳公鑰至 GitHub

```bash
gh auth refresh -s write:gpg_key   # 若尚未授權 gpg_key scope
se-gpg export-public | gh gpg-key add -
```

或執行 `se-gpg export-public` 後貼到 **GitHub → Settings → SSH and GPG keys → New GPG key**。

### 4. （選用）註冊 WebAuthn / FIDO2 Passkey

```bash
se-gpg passkey register --label "m3air gh passkey"
se-gpg config --prefer-auth passkey
```

### 5. 日常簽章與驗證

```bash
# 視窗內自動簽章；超時自動觸發 Passkey / Touch ID 激活
git commit -m "Signed by Apple Secure Enclave"

# 使用標準 git / gpg 驗證
git verify-commit HEAD

# 查看解鎖狀態與剩餘秒數
se-gpg status

# 手動激活或立即上鎖
se-gpg unlock --passkey
se-gpg lock
```

---

## 指令總覽

| 指令 | 說明 |
| :--- | :--- |
| `se-gpg init [options]` | 產生 Secure Enclave P-256 GPG 金鑰（`--name`、`--email`、`--auth-mode touchid\|hybrid`、`--ttl 1..300`、`--setup-git`、`--force`） |
| `se-gpg status` | 查看 Key ID、Fingerprint、agent 狀態、驗證模式、Passkey 與剩餘解鎖秒數 |
| `se-gpg unlock [--touchid\|--passkey]` | 手動激活簽章視窗（最長 300 秒） |
| `se-gpg lock` | 立即上鎖並失效目前 `LAContext` / session |
| `se-gpg export-public` | 輸出 ASCII-armored OpenPGP 公鑰（供上傳 GitHub） |
| `se-gpg passkey register [--label ...]` | 開啟一次性 `http://localhost:<port>` 註冊 WebAuthn / FIDO2 Passkey |
| `se-gpg passkey auth` | 測試 Passkey 驗證 |
| `se-gpg passkey remove` | 移除已註冊的 Passkey |
| `se-gpg config [--ttl 1..300] [--prefer-auth touchid\|passkey]` | 調整超時秒數上限（≤ 300s）與預設激活方式 |
| `se-gpg setup-git [--global\|--local]` | 自動設定 `gpg.format`、`gpg.program`、`user.signingkey`、`commit.gpgsign`、`tag.gpgsign` |
| `se-gpg agent [--foreground] [--tcp-port <PORT>] [--stop]` | 管理本機 Unix socket agent 與供 Docker / Dev Container 使用之驗證 TCP bridge |

---

## Dev Container、Docker-Wrapper 與 Covpages

- **Dev Container（`.devcontainer/`）**：在 Linux VS Code Dev Container 內開發，並透過 `host.docker.internal:19823` 遠端呼叫 **macOS 本機的 Apple Secure Enclave** 簽章（私鑰 `key.se` 絕不掛載進容器）。詳見 [.devcontainer/README.md](.devcontainer/README.md)。
- **Docker-Wrapper CLI（`bin/se-gpg-docker.sh`）**：支援 Docker / Podman（`build`、`shell`、`run`、`status`、`unlock`、`lock`、`covpages`），自動啟動本機驗證 TCP bridge 並於容器內設定 `/usr/local/bin/se-gpg-remote`。詳見 [docs/DOCKER.md](docs/DOCKER.md)。
- **Covpages 測試覆蓋率報告（`docs/covpages/`）**：執行 `./scripts/generate-covpages.sh` 自動收集 Swift LLVM LCOV 覆蓋率並產出 GitHub Primer 風格覆蓋率網站：[覆蓋率報告](https://yongjhih.github.io/secure-enclave-gpg/covpages/)。

---

## 方案比較

| 方案 | 私鑰存於 Secure Enclave | 標準 OpenPGP (GPG) 格式 | 自動簽章視窗（≤ 5 分鐘） | Passkey / WebAuthn 激活 |
| :--- | :---: | :---: | :---: | :---: |
| **`se-gpg`（本專案）** | **是（NIST P-256）** | **是（RFC 4880 / 6637）** | **是（硬性上限 300s）** | **是（內建 ES256 驗證）** |
| 傳統 `gpg` + `pinentry-mac` | 否（加密檔存磁碟） | 是 | 是（`gpg-agent`） | 否 |
| Git SSH Signing（`Secretive`） | 是（NIST P-256） | 否（僅 SSH 格式） | 否（每次問或永不問） | 否 |

---

## 安全性與測試

- **免 Apple Developer 憑證**：採用 Swift `CryptoKit.SecureEnclave.P256.Signing.PrivateKey.dataRepresentation`，避開 C / Go / Rust 呼叫 `Security.framework` 時常見的 `-34018 errSecMissingEntitlement` 限制。
- **權限隔離**：`~/.se-gpg`（`0700`）、`config.json` / `key.se` / `agent.sock`（`0600`），且每次 IPC 連線皆以 `getpeereid()` 檢查同行 UID。
- **完整 WebAuthn 密碼學驗證**：純 Swift 實作 RFC 8949 CBOR / COSE ES256 解析，校驗 `challenge`、`origin`、`rpIdHash`、`UP` + `UV` flags、`signCount` 防重放，並以 `CryptoKit` 驗證 ECDSA P-256 簽章。

執行測試（含真實 Secure Enclave + 真實 `gpg --verify` + 真實 `git commit` / `git verify-commit` 端對端驗證）：

```bash
swift test
```
