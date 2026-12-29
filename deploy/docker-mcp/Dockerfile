# Hardened, multi-stage, non-root, read-only container for quorumproof-verify MCP stdio server.
# Requires zero outbound network access at runtime (--network=none --read-only).
# Build from repo root: docker build -f deploy/docker-mcp/Dockerfile -t quorumproof-verify-mcp .

ARG PYTHON_BASE=python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

FROM ${PYTHON_BASE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY pyproject.toml LICENSE README.md ./
COPY src ./src

COPY deploy/docker-mcp/requirements.lock ./
RUN echo 'a97ee54c0e7ec460a8e961b5961eb9ec04e61f5d00b223c4ab6922aff6cc3494  requirements.lock' | sha256sum -c - \
    && python -I -m pip --isolated install --no-cache-dir --no-compile --only-binary=:all: --require-hashes -r requirements.lock \
    && python -I -m pip --isolated install --no-cache-dir --no-compile --no-index --no-deps --no-build-isolation . \
    && python -I -m pip --isolated check \
    && python -I -c 'from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey' \
    && find /opt/venv -name '*.pyc' -delete \
    && find /opt/venv -name '__pycache__' -type d -prune -exec rm -rf {} +

FROM ${PYTHON_BASE} AS runtime

LABEL org.opencontainers.image.title="QuorumProof Offline Evidence Verifier MCP" \
      org.opencontainers.image.description="Zero-network, zero-LLM deterministic MCP stdio server for verifying SHA-256 + Ed25519 QuorumProof evidence bundles, manifests, multiset parity, and decimal rounding." \
      org.opencontainers.image.source="https://github.com/Quorum-Proof/quorumproof-verify" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="io.github.Quorum-Proof/quorumproof-verify"

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME="/tmp"

RUN groupadd --gid 65532 --system qpverify \
    && useradd --uid 65532 --gid 65532 --system --no-create-home --shell /usr/sbin/nologin qpverify \
    && mkdir -p /workspace \
    && chown root:root /workspace \
    && chmod 0555 /workspace

COPY --from=builder --chown=root:root /opt/venv /opt/venv

WORKDIR /workspace
USER 65532:65532

ENTRYPOINT ["/opt/venv/bin/python", "-m", "quorumproof_verify.cli", "mcp"]
