FROM mcr.microsoft.com/devcontainers/base:bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    gnupg \
    python3 \
    curl \
    ca-certificates \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

COPY bin/se-gpg-remote /usr/local/bin/se-gpg-remote
RUN chmod +x /usr/local/bin/se-gpg-remote
