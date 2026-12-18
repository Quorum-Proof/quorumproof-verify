FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY LICENSE README.md pyproject.toml ./
COPY src ./src

RUN useradd --create-home --shell /usr/sbin/nologin qpverify

USER qpverify

ENTRYPOINT ["python", "-m", "quorumproof_verify.cli", "mcp"]
