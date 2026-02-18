FROM python:3.13.12-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY app/ ./data/
COPY data/ ./data/
COPY run.py .

# Non-root user for security
RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

CMD ["python", "run.py"]