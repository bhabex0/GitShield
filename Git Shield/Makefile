# GitShield - build/test/deploy targets.
# Repaired 2026-12-26 (audit: unterminated quote broke every target; targets
# invoked the nonexistent gitshield.cli.commands module; --cov=gitshield
# pointed at the legacy package). The real CLI entry point is `src.main`.

.PHONY: help setup init test lint scan docker-build docker-run deploy clean demo

help:
	@echo "GitShield - Available targets:"
	@echo "  setup        Install dependencies"
	@echo "  init         Initialize the database"
	@echo "  test         Run the test suite (pytest)"
	@echo "  lint         Run ruff (flake8 if installed)"
	@echo "  scan         Run a demo scan (no GitHub token needed)"
	@echo "  docker-build Build the Docker image"
	@echo "  docker-run   Start with Docker Compose"
	@echo "  deploy       Rebuild + start with Docker Compose"
	@echo "  demo         End-to-end demo scan + JSON export"
	@echo "  clean        Clean build artifacts"

setup:
	pip install -r requirements.txt

init:
	python -m src.main --init-db --config src/config.example.yaml

test:
	python -m pytest tests/ -q

lint:
	-python -m ruff check src/ tests/
	-python -m flake8 src/ --max-line-length=180 --ignore=E203,W503,E704,F811,F841,E741

scan:
	python -m src.main --demo --config src/config.example.yaml

docker-build:
	docker build -t gitshield:latest .

docker-run:
	docker compose up -d

deploy:
	docker compose up -d --build

demo:
	python -m src.main --demo --config src/config.example.yaml
	python -m src.main --export-json findings.json --config src/config.example.yaml

clean:
	-find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	-find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache/ build/ dist/ *.egg-info/
