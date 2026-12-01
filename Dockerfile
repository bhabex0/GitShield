# GitShield - Production Dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY src/ ./src/
COPY sql/ ./sql/
COPY data/ ./data/
COPY .env.example ./

# Create data directory
RUN mkdir -p /app/data

# Environment
ENV DATABASE_URL=sqlite:////app/data/gitshield.db
ENV LOG_LEVEL=INFO
ENV JSON_LOGS=false

# Run scan on schedule (example: every 6 hours via cron sidecar or external scheduler)
CMD ["python", "-m", "src.main", "--config", "src/config.example.yaml"]