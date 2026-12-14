FROM python:3.11-slim
ARG GITLEAKS_VERSION=8.21.2
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 WORK_DIR=/work \
    SEMGREP_SEND_METRICS=off
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
# Gitleaks (secret scanner) static binary
ADD https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz /tmp/gitleaks.tgz
RUN tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks && rm /tmp/gitleaks.tgz && gitleaks version
WORKDIR /app
COPY requirements.txt requirements-analysis.txt ./
RUN pip install -r requirements.txt -r requirements-analysis.txt
COPY common ./common
COPY mcp_servers/__init__.py ./mcp_servers/__init__.py
COPY mcp_servers/analysis_mcp ./mcp_servers/analysis_mcp
RUN useradd -m -u 10001 appuser && mkdir -p /work && chown -R appuser /app /work
USER appuser
EXPOSE 8000
CMD ["python", "-m", "mcp_servers.analysis_mcp.server"]
