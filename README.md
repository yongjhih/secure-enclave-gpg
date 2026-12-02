# secure-enclave-gpg (`se-gpg`)

A zero-dependency macOS Swift CLI that brings **real OpenPGP (GPG) commit & tag signing** backed by **Apple Secure Enclave (ECDSA NIST P-256)**, with a **strict hardware-capped auto-sign window (max 5 minutes)** and **Touch ID + WebAuthn/FIDO2 Passkey** re-activation.

## How It Works

1. **Private key never leaves Apple Secure Enclave**:
   - Uses `CryptoKit.SecureEnclave.P256.Signing.PrivateKey` (NIST P-256).
   - Stores only the hardware-UID-encrypted opaque `dataRepresentation` blob in `~/.se-gpg/key.se` (`0600`) — non-exportable and bound strictly to this Mac's Secure Enclave.
2. **100% Standard OpenPGP (RFC 4880 + RFC 6637)**:
   - Encodes v4 ECDSA NIST P-256 public keys (`OID 1.2.840.10045.3.1.7`), User ID self-certifications, and detached binary signatures.
   - Verifies natively with `gpg --verify`, `git verify-commit`, and GitHub **Verified** GPG badges.
   - Acts as a drop-in `git` `gpg.program`: signing goes through Secure Enclave; `--verify` (and keys not managed by `se-gpg`) transparently delegate to real `gpg`.
3. **Strict ≤ 5-Minute Auto-Sign Window + Touch ID / Passkey Re-Activation**:
   - A per-user Unix domain socket agent (`~/.se-gpg/agent.sock`, `0600`, peer-UID enforced via `getpeereid`) holds the active session for at most **300 seconds (5 minutes)** — matching macOS `LATouchIDAuthenticationMaximumAllowableReuseDuration`.
   - Within the window, `git commit` signs automatically without re-prompting.
   - Once timed out (or after `se-gpg lock`), the agent immediately calls `LAContext.invalidate()`, requiring fresh authentication on the next commit.
   - Supports two auth modes:
     - **`touchid` (default — Strict Hardware Enclave ACL)**: Secure Enclave key is created with `[.privateKeyUsage, .userPresence]`. Apple's Secure Enclave chip itself enforces LocalAuthentication (Touch ID / Apple Watch / macOS password). Registering a Passkey enables **Passkey + Touch ID 2FA** (`se-gpg unlock --passkey`).
     - **`hybrid`**: Private key remains strictly non-exportable inside Secure Enclave (`[.privateKeyUsage]`), and the agent unlocks the ≤5m window via **either** Touch ID **or** a cryptographically verified **WebAuthn/FIDO2 Passkey** (iCloud Keychain, 1Password, Touch ID WebAuthn, or YubiKey via ephemeral `http://localhost:<port>`).

## Build & Install

```bash
swift build -c release
mkdir -p ~/.local/bin
cp .build/release/se-gpg ~/.local/bin/se-gpg
```

Ensure `~/.local/bin` is in your `PATH` (e.g. `export PATH="$HOME/.local/bin:$PATH"` in `~/.zshrc`).

## Quick Start

### 1. Initialize your Secure Enclave GPG key & configure Git

Default strict hardware mode (Touch ID / Apple Watch / macOS password, 5-minute window):
```bash
se-gpg init --setup-git
```

Or hybrid mode (allows unlocking with Touch ID **or** standalone WebAuthn Passkey):
```bash
se-gpg init --auth-mode hybrid --setup-git
```

Custom window (strictly capped at `300` seconds / 5 minutes):
```bash
se-gpg init --ttl 180 --setup-git
```

### 2. Upload your OpenPGP public key to GitHub

```bash
se-gpg export-public | gh gpg-key add -
```

*(Or copy the output of `se-gpg export-public` into GitHub → Settings → SSH and GPG keys → New GPG key.)*

### 3. (Optional) Register a WebAuthn / FIDO2 Passkey

```bash
se-gpg passkey register --label "Mac / YubiKey Passkey"
```

To prefer Passkey automatically when the 5-minute window expires:
```bash
se-gpg config --prefer-auth passkey
```

### 4. Daily Usage

```bash
# Normal git commits auto-sign within the active 5-minute window;
# when expired, Touch ID (or Passkey) activates automatically:
git commit -m "Signed by Apple Secure Enclave"

# Verify with standard git / gpg:
git verify-commit HEAD

# Inspect session status & remaining seconds:
se-gpg status

# Manually activate or immediately lock:
se-gpg unlock             # uses preferred auth (Touch ID by default)
se-gpg unlock --passkey   # activate via WebAuthn/FIDO2 Passkey
se-gpg lock               # immediately invalidate active session
```

## Testing

```bash
swift test
```

Tests verify:
- Real Apple Secure Enclave P-256 signing + real `gpg --import` + real `gpg --verify`
- End-to-end `git commit` + `git verify-commit` over Unix domain socket agent (including zero re-prompt within TTL)
- Strict 300s hardware TTL clamping, expiration, manual locking, and 2FA enforcement
- WebAuthn CBOR / COSE ES256 / ECDSA P-256 registration & assertion verification (including challenge, origin, UV flag, and signCount rollback checks)
