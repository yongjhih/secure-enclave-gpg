# secure-enclave-gpg Dev Container

This directory provides a [Development Container](https://containers.dev/) configuration that lets you develop inside a Linux container (VS Code Dev Containers / Docker Desktop on macOS) while signing `git commit` and `git tag -s` using your **macOS host's Apple Secure Enclave + Touch ID / Passkey**.

## Security Boundary

- **Private key never enters the container**: `~/.se-gpg/key.se` is intentionally **not** mounted.
- Only read-only metadata (`config.json`, `public.asc`) and a 32-byte bearer token (`bridge.token`) are mounted.
- Signing requests travel over `host.docker.internal:19823` to your macOS host `se-gpg agent` (bound strictly to `127.0.0.1:19823`), which enforces the ≤ 5-minute window and prompts Touch ID / WebAuthn Passkey on macOS when expired.

## Quick Start

1. On your macOS host, make sure `se-gpg` is initialized and start the authenticated localhost TCP bridge:
   ```bash
   se-gpg init --setup-git
   se-gpg agent --stop || true
   se-gpg agent --tcp-port 19823
   ```
2. Open this repository in VS Code and run **Dev Containers: Reopen in Container**.
3. Inside the container terminal, verify bridge connectivity and commit as usual:
   ```bash
   se-gpg-remote status
   git commit -m "Signed from Linux Dev Container via Mac Secure Enclave"
   git verify-commit HEAD
   ```
