# secure-enclave-gpg (`se-gpg`)

[English](README.md) | [繁體中文](README.zh-TW.md) | [Documentation (GitHub Pages)](https://yongjhih.github.io/secure-enclave-gpg/) | [Coverage Report (covpages)](https://yongjhih.github.io/secure-enclave-gpg/covpages/)

[![Coverage](https://yongjhih.github.io/secure-enclave-gpg/covpages/badge.svg)](https://yongjhih.github.io/secure-enclave-gpg/covpages/)
[![Devcontainer](https://img.shields.io/badge/devcontainer-ready-blue.svg)](.devcontainer/README.md)
[![Docker](https://img.shields.io/badge/docker--wrapper-ready-informational.svg)](docs/DOCKER.md)

**Real OpenPGP (GPG) Git commit & tag signing backed by Apple Secure Enclave (ECDSA NIST P-256), with a strict hardware-capped 5-minute auto-sign window and Touch ID / WebAuthn Passkey re-activation.**

- **Hardware-bound private key**: Private key is generated inside Apple Secure Enclave and **cannot be exported**. Only the hardware-UID-encrypted opaque token blob is stored on disk (`~/.se-gpg/key.se`, `0600`).
- **100% Standard OpenPGP (RFC 4880 + RFC 6637)**: Emits standard v4 ECDSA NIST P-256 public keys and detached signatures verified natively by `gpg --verify`, `git verify-commit`, and GitHub's **Verified** badge.
- **Strict ≤ 5-Minute Auto-Sign Window**: Auto-signs commits seamlessly within the active window (capped at macOS `LATouchIDAuthenticationMaximumAllowableReuseDuration` = `300s`). Automatically invalidates the session on timeout or `se-gpg lock`.
- **Touch ID + WebAuthn/FIDO2 Passkey**: Supports macOS Touch ID / Apple Watch / system password **and** WebAuthn/FIDO2 Passkeys (iCloud Keychain, 1Password, Touch ID WebAuthn, YubiKey) with zero external dependencies and no Apple Developer certificate required.

---

## Application Scenarios

### 1. AI Coding Agents & Automated Git Workflows
When working with AI coding assistants (e.g., Antigravity, Claude Code, Codex) or automated refactor scripts, you want commits signed **without** leaving an unencrypted GPG key unlocked forever. Unlock `se-gpg` once for up to 5 minutes while actively supervising the session; once timed out, background processes are cryptographically blocked from signing until you tap Passkey / Touch ID again.

### 2. High-Velocity Local Development (`git rebase`, Multi-Commit)
Interactive rebases, cherry-picks, and rapid commits become painful when hardware tokens demand a physical tap on *every single commit*. `se-gpg` activates once on the first commit and signs every commit in the batch smoothly during the 5-minute window, then automatically locks itself.

### 3. Supply-Chain Security & Enterprise Compliance (SOC 2 / SLSA)
Organizations often mandate **OpenPGP (GPG)** signatures (not SSH signatures) and prohibit raw private keys on disk. `se-gpg` satisfies both: standard OpenPGP signatures verified by GitHub/GitLab/GnuPG, with non-exportable private keys bound strictly to each Mac's Apple Silicon Secure Enclave—zero extra hardware tokens to procure or lose.

### 4. Dual-Factor Passkey + Biometric Signing (2FA) or Standalone Passkey
- **`touchid` mode (default, strict hardware ACL)**: The Secure Enclave key carries `[.privateKeyUsage, .userPresence]`. Registering a Passkey (`--prefer-auth passkey`) enforces **2FA (WebAuthn Passkey + Touch ID)** to open each 5-minute signing window.
- **`hybrid` mode**: The private key still never leaves Secure Enclave (`[.privateKeyUsage]`), while the local agent accepts **either** Touch ID **or** a standalone WebAuthn/FIDO2 Passkey (YubiKey / iCloud / 1Password) to activate each ≤ 5-minute window.

### 5. Open Source Maintainer Release Tagging (`git tag -s`)
Protect release tags and protected `main` branches with hardware-backed ECDSA P-256 signatures. Even if `~/.se-gpg/key.se` is copied off your machine, it is bound to your Mac's Secure Enclave hardware UID key and useless anywhere else.

### 6. Drop-In Coexistence with Existing GPG Keys
`se-gpg` acts as Git's `gpg.program`. Signing requests for your Secure Enclave key go through the local agent; `--verify` and any legacy RSA/Ed25519 keys are transparently delegated to your system `gpg`.

---

## Architecture

```text
git commit / git tag -s
   │  (--status-fd=2 -bsau <KEYID>)
   ▼
se-gpg CLI ──(--verify / other key)──▶ system gpg (/opt/homebrew/bin/gpg)
   │  (OpenPGP SHA-256 hash input over Unix socket ~/.se-gpg/agent.sock, 0600 + UID check)
   ▼
se-gpg agent (strict <= 300s hardware TTL)
   ├─ Active window? ──────────▶ Sign inside Apple Secure Enclave (ECDSA P-256)
   └─ Locked / Expired (>5m)? ─▶ Re-activate via Touch ID and/or WebAuthn Passkey
                                  └─ Cache LAContext <= 300s, auto-invalidate on expiry
   ▼
ASCII-armored OpenPGP v4 Signature ──▶ git commit ──▶ GitHub Verified ✅
```

---

## Quick Start

### 1. Build & Install (macOS 13+, Apple Silicon / T2 with Secure Enclave)

```bash
git clone git@github.com:yongjhih/secure-enclave-gpg.git
cd secure-enclave-gpg
swift build -c release
mkdir -p ~/.local/bin
install -m 755 .build/release/se-gpg ~/.local/bin/se-gpg
```

Ensure `~/.local/bin` is in your `PATH`.

### 2. Initialize Your Secure Enclave GPG Key & Configure Git

```bash
# Strict hardware .userPresence mode (default TTL: 300s = 5 min)
se-gpg init --setup-git

# Or hybrid mode (unlock with Touch ID OR standalone Passkey)
se-gpg init --auth-mode hybrid --setup-git
```

### 3. Upload Public Key to GitHub

```bash
gh auth refresh -s write:gpg_key   # if needed
se-gpg export-public | gh gpg-key add -
```

Or copy `se-gpg export-public` into **GitHub → Settings → SSH and GPG keys → New GPG key**.

### 4. (Optional) Register a WebAuthn / FIDO2 Passkey

```bash
se-gpg passkey register --label "My Mac / YubiKey Passkey"
se-gpg config --prefer-auth passkey
```

### 5. Sign & Verify Commits

```bash
git commit -m "Signed by Apple Secure Enclave"
git verify-commit HEAD
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `se-gpg init [options]` | Generate a Secure Enclave P-256 GPG key (`--name`, `--email`, `--auth-mode touchid\|hybrid`, `--ttl 1..300`, `--setup-git`, `--force`) |
| `se-gpg status` | Show key ID, fingerprint, agent state, auth mode, Passkey status, and remaining unlock seconds |
| `se-gpg unlock [--touchid\|--passkey]` | Manually activate the signing window (max 300s) |
| `se-gpg lock` | Immediately lock and invalidate the active `LAContext` / session |
| `se-gpg export-public` | Print ASCII-armored OpenPGP public key block |
| `se-gpg passkey register [--label ...]` | Register a WebAuthn/FIDO2 Passkey via ephemeral `http://localhost:<port>` |
| `se-gpg passkey auth` | Verify registered Passkey interactively |
| `se-gpg passkey remove` | Remove registered Passkey |
| `se-gpg config [--ttl 1..300] [--prefer-auth touchid\|passkey]` | Update runtime TTL cap and default re-activation method |
| `se-gpg setup-git [--global\|--local]` | Configure `gpg.format`, `gpg.program`, `user.signingkey`, `commit.gpgsign`, `tag.gpgsign` |
| `se-gpg agent [--foreground] [--tcp-port <PORT>] [--stop]` | Manage local Unix socket agent & authenticated localhost TCP bridge for Docker / Dev Containers |

---

## Dev Container, Docker-Wrapper & Covpages

- **Dev Container (`.devcontainer/`)**: Develop inside a Linux VS Code Dev Container while signing Git commits using your **macOS host's Apple Secure Enclave** over `host.docker.internal:19823` (`key.se` is never mounted into the container). See [.devcontainer/README.md](.devcontainer/README.md).
- **Docker-Wrapper CLI (`bin/se-gpg-docker.sh`)**: Zero-setup wrapper for Docker/Podman (`build`, `shell`, `run`, `status`, `unlock`, `lock`, `covpages`) that auto-starts the authenticated host bridge and configures `/usr/local/bin/se-gpg-remote`. See [docs/DOCKER.md](docs/DOCKER.md).
- **Covpages Coverage Dashboard (`docs/covpages/`)**: Run `./scripts/generate-covpages.sh` to collect Swift LLVM LCOV coverage and build the GitHub Primer coverage dashboard at [`docs/covpages/`](https://yongjhih.github.io/secure-enclave-gpg/covpages/).

---

## Comparison

| Approach | Private Key in Secure Enclave | Standard OpenPGP / GPG | Auto-Sign Window (≤ 5m) | Passkey / WebAuthn Activation |
| :--- | :---: | :---: | :---: | :---: |
| **`se-gpg` (`touchid` / `hybrid`)** | **Yes (NIST P-256)** | **Yes (RFC 4880 / 6637)** | **Yes (hard cap 300s)** | **Yes (Built-in ES256 verifier)** |
| Traditional `gpg` + `pinentry-mac` | No (encrypted file on disk) | Yes | Yes (`gpg-agent`) | No |
| Git SSH Signing (`Secretive`) | Yes (NIST P-256) | No (SSH format only) | No (always prompt or never) | No |

---

## Security Notes & Testing

- **No Apple Developer certificate required**: Uses Swift `CryptoKit.SecureEnclave.P256.Signing.PrivateKey.dataRepresentation` directly, avoiding `errSecMissingEntitlement (-34018)` seen in C/Go/Rust `Security.framework` CLIs.
- **Socket & File Permissions**: `~/.se-gpg` (`0700`), `config.json` / `key.se` / `agent.sock` (`0600`), plus `getpeereid()` UID enforcement on every IPC connection.
- **WebAuthn Verification**: Full CBOR/COSE ES256 parsing, `challenge`, `origin`, `rpIdHash`, `UP` + `UV` flags, `signCount` rollback protection, and `CryptoKit` P-256 ECDSA signature verification.

Run the test suite (includes real Secure Enclave + `gpg --verify` + end-to-end `git commit` / `git verify-commit` tests):

```bash
swift test
```
