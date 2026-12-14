FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY common ./common
COPY mcp_servers/__init__.py ./mcp_servers/__init__.py
COPY mcp_servers/github_mcp ./mcp_servers/github_mcp
RUN useradd -m -u 10001 appuser && chown -R appuser /app
USER appuser
EXPOSE 8000
CMD ["python", "-m", "mcp_servers.github_mcp.server"]
