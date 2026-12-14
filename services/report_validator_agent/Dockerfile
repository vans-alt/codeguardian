FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY common ./common
COPY services/__init__.py ./services/__init__.py
COPY services/report_validator_agent ./services/report_validator_agent
RUN useradd -m -u 10001 appuser && mkdir -p /data && chown -R appuser /app /data
USER appuser
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "services.report_validator_agent.main:app", "--host", "0.0.0.0", "--port", "8000"]
