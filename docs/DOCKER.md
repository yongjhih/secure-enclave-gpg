# Dev Container, Docker-Wrapper & Covpages Guide

`secure-enclave-gpg` provides first-class support for:

1. **Dev Containers (`.devcontainer/`)**: Sign Git commits inside Linux VS Code Dev Containers via your macOS host's Apple Secure Enclave.
2. **Docker-Wrapper CLI (`bin/se-gpg-docker.sh`)**: Run commands or an interactive Linux shell inside Docker/Podman with automatic Secure Enclave host-bridge orchestration.
3. **Covpages (`scripts/generate-covpages.sh`)**: Collect real Swift LLVM LCOV coverage and publish a GitHub Primer coverage dashboard at `docs/covpages/`.

---

## 1. How Container-to-Mac Secure Enclave Signing Works

Linux containers cannot access Apple's Secure Enclave directly. Instead of copying any private key into Docker:

1. The macOS host runs `se-gpg agent --tcp-port 19823`, bound strictly to `127.0.0.1:19823` and protected by a 32-byte random bearer token (`~/.se-gpg/bridge.token`, mode `0600`).
2. Inside the container, `/usr/local/bin/se-gpg-remote` acts as Git's `gpg.program`.
3. `key.se` is **never mounted** into the container. When you run `git commit` inside Docker, `se-gpg-remote` sends only the OpenPGP SHA-256 hash input over `host.docker.internal:19823` with the bearer token.
4. Your macOS host signs inside Apple Secure Enclave (using the active ≤ 5m window, or triggering Touch ID / Passkey on macOS if expired) and returns the 64-byte ECDSA P-256 signature.
5. `se-gpg-remote` assembles the standard OpenPGP v4 signature packet and delegates `--verify` to Linux `gpg`.

---

## 2. Docker-Wrapper CLI (`bin/se-gpg-docker.sh`)

```bash
# Build local image (se-gpg-docker:latest)
./bin/se-gpg-docker.sh build

# Check host Secure Enclave bridge status from inside Docker
./bin/se-gpg-docker.sh status

# Start an interactive Linux shell with Secure Enclave git signing preconfigured
./bin/se-gpg-docker.sh shell

# Run a one-off git commit or verification inside Docker
./bin/se-gpg-docker.sh run git verify-commit HEAD

# Generate covpages report inside Docker
./bin/se-gpg-docker.sh covpages generate --input coverage/lcov.info --output docs/covpages
```

---

## 3. Dev Container (`.devcontainer/`)

1. On macOS host, start the localhost bridge:
   ```bash
   se-gpg agent --stop || true
   se-gpg agent --tcp-port 19823
   ```
2. Open the repo in VS Code → **Dev Containers: Reopen in Container**.
3. `.devcontainer/post-create.sh` imports your public key and configures `gpg.program = /usr/local/bin/se-gpg-remote` automatically.

---

## 4. Covpages Coverage Dashboard (`docs/covpages/`)

Generate Swift LLVM LCOV coverage and build the static GitHub Pages coverage dashboard:

```bash
./scripts/generate-covpages.sh
```

The report is published at `https://yongjhih.github.io/secure-enclave-gpg/covpages/` with an SVG badge at `docs/covpages/badge.svg`.
