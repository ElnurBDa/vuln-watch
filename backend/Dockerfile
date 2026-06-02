# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder
WORKDIR /app
RUN pip install --no-cache-dir uv
COPY pyproject.toml README.md ./
COPY app ./app
RUN uv venv /opt/venv && . /opt/venv/bin/activate && uv pip install --no-cache .

FROM python:3.12-slim AS runtime
WORKDIR /app
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libstdc++6 \
        curl \
        ca-certificates \
        git \
        nodejs \
        npm \
    && curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \
        | sh -s -- -b /usr/local/bin \
    && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin \
    && mkdir -p /trivy-cache \
    && TRIVY_CACHE_DIR=/trivy-cache TRIVY_NONINTERACTIVE=true trivy image --download-db-only \
    && groupadd --gid 1000 app && useradd --uid 1000 --gid app --create-home app \
    && chown -R app:app /trivy-cache \
    && rm -rf /var/lib/apt/lists/*
# P-12: runtime path == build-time path so a freshly-created named volume is
# auto-seeded by Docker with the baked DB. npm is installed for P-11 (lockfile
# regeneration during remediation PR creation).
ENV TRIVY_CACHE_DIR=/trivy-cache
COPY --from=builder /opt/venv /opt/venv
COPY --chown=app:app app ./app
COPY --chown=app:app pyproject.toml ./
USER app
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
