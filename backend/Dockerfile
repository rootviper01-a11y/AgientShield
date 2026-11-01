FROM python:3.12-slim

# Security: run as non-root
RUN addgroup --system agentshield && adduser --system --ingroup agentshield agentshield

WORKDIR /app

# Install uv for fast dependency installation
RUN pip install --no-cache-dir uv==0.5.4

# Copy dependency manifest first (layer cache)
COPY pyproject.toml ./

# Install dependencies (no dev extras in production image)
RUN uv pip install --system --no-cache -e .

# Copy application code
COPY --chown=agentshield:agentshield . .

USER agentshield

EXPOSE 8000

# Production command (docker-compose dev overrides this with --reload)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]

