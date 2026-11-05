FROM python:3.12-slim

# Security: run as non-root
RUN addgroup --system agentshield && adduser --system --ingroup agentshield agentshield

WORKDIR /app

# Install uv for fast dependency installation.
# uv is build-time only, but 0.5.4 carried six advisories (PYSEC-2026-2001/2295/4321,
# CVE-2026-114110, GHSA-w476-p2h3-79g9 / GHSA-4gg8-gxpx-9rph); the whole chain is
# fixed from 0.13.4 up. pip itself is patched in the same layer because the slim
# base ships a release with open advisories, and it stays in the image.
RUN pip install --no-cache-dir --upgrade "pip>=26.2.0" \
    && pip install --no-cache-dir uv==0.13.7

# Copy the dependency manifest and its lock (layer cache)
COPY pyproject.toml uv.lock ./

# Install the locked production set rather than re-resolving transitives: the image
# then contains exactly what CI and the test suite validated, and a FastAPI release
# published after this build cannot drag a vulnerable starlette into a new image.
RUN uv export --frozen --no-dev --no-emit-project -q -o /tmp/requirements-prod.txt \
    && uv pip install --system --no-cache -r /tmp/requirements-prod.txt

# Copy application code (`app` is imported from WORKDIR, not pip-installed)
COPY --chown=agentshield:agentshield . .

USER agentshield

EXPOSE 8000

# Production command (docker-compose dev overrides this with --reload)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]

