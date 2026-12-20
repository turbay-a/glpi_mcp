FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install .

# no root, no secrets in the image: configuration comes only from environment variables
RUN useradd --system --no-create-home glpi
USER glpi

# Default: MCP over stdio (`docker run -i`, no -t).
# Network mode: GLPI_MCP_TRANSPORT=http GLPI_MCP_HOST=0.0.0.0 GLPI_MCP_TOKENS=... (bearer token required).
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import os,sys,urllib.request; \
sys.exit(0) if os.environ.get('GLPI_MCP_TRANSPORT')!='http' else urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('GLPI_MCP_PORT','8000'), timeout=3)"
ENTRYPOINT ["glpi-mcp"]
