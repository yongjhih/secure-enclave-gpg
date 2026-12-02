# Lightweight container image for secure-enclave-gpg remote signing & covpages
FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    gnupg \
    python3 \
    ca-certificates \
    curl \
    bash \
    && rm -rf /var/lib/apt/lists/*

COPY bin/se-gpg-remote /usr/local/bin/se-gpg-remote
RUN chmod +x /usr/local/bin/se-gpg-remote

ENV SE_GPG_AGENT_HOST=host.docker.internal
ENV SE_GPG_AGENT_PORT=19823
ENV SE_GPG_HOME=/home/node/.se-gpg

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/se-gpg-remote"]
CMD ["--help"]
