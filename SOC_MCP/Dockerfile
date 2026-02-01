# Security SOC MCP Server
# Multi-stage build for optimized production image

# ============================================================================
# Stage 1: Builder
# ============================================================================
FROM python:3.12-slim as builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Create virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# ============================================================================
# Stage 2: Production
# ============================================================================
FROM python:3.12-slim as production

# Security: Run as non-root user
RUN groupadd -r socmcp && useradd -r -g socmcp socmcp

WORKDIR /app

# Copy virtual environment from builder
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Set Python environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Copy application code
COPY --chown=socmcp:socmcp src/ ./src/
COPY --chown=socmcp:socmcp scripts/ ./scripts/
COPY --chown=socmcp:socmcp tests/ ./tests/
COPY --chown=socmcp:socmcp pytest.ini ./

# Create logs directory
RUN mkdir -p /app/logs && chown -R socmcp:socmcp /app/logs

# Switch to non-root user
USER socmcp

# Expose ports
# 8000: MCP HTTP transport
EXPOSE 8000

# Default command: Run MCP server with HTTP transport
CMD ["python", "src/server.py", "--http", "--port", "8000"]
