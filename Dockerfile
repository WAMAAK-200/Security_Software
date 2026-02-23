FROM python:3.13.12-slim

WORKDIR /app


ENV PYTHONPATH=/app

# Update pip
RUN pip install --upgrade pip

# Install build dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . /tmp/src/
RUN mkdir -p /app/app /app/data && \
    # Copy app files
    cp -r /tmp/src/app/* /app/app/ 2>/dev/null || true && \
    cp /tmp/src/app/main.py /app/app/ 2>/dev/null || true && \
    # Copy data files (both wordlists AND passlist)
    cp -r /tmp/src/data/wordlists /app/data/ 2>/dev/null || true && \
    cp -r /tmp/src/data/passlist /app/data/ 2>/dev/null || true && \
    # Copy run.py to /app (not /app/app)
    cp /tmp/src/run.py /app/ 2>/dev/null || true && \
    # Ensure __init__.py exists
    touch /app/app/__init__.py && \
    # Debug output
    echo "=== /app ===" && ls -la /app/ && \
    echo "=== /app/app ===" && ls -la /app/app/ && \
    echo "=== /app/data ===" && ls -la /app/data/



# Non-root user for security
RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

CMD ["python", "run.py"]