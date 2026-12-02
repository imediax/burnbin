FROM python:3.12-slim

WORKDIR /app

# Ensure non-root appuser and writable data directory for SQLite
RUN groupadd -r appuser && useradd -r -g appuser appuser && \
    mkdir -p /app/data && chown -R appuser:appuser /app

# Copy only required backend and static web assets
COPY app.py db.py /app/
COPY static /app/static

# Ensure proper permissions
RUN chown -R appuser:appuser /app

USER appuser

# Cloud Run defaults: injects PORT (default 8080)
ENV PYTHONUNBUFFERED=1
ENV PORT=8080
ENV DB_PATH=/app/data/secrets.db

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/health', timeout=3)" || exit 1

CMD ["python3", "app.py"]
