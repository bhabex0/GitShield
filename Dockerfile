FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY .env.example .env

ENV DATABASE_URL=sqlite:///./data/gitshield.db
ENV DEMO_MODE=true

EXPOSE 8080

CMD ["python", "-m", "uvicorn", "gitshield.dashboard.app:app", "--host", "0.0.0.0", "--port", "8080"]