.PHONY: setup test lint scan docker-build docker-run deploy clean help

.PHONY: help
help:
	@echo "GitShield - Available targets:"
	@echo "  setup       Install dependencies and initialize database"
	@echo "  test        Run test suite"
	@echo "  lint        Run linting (ruff/flake8)"
	@echo "  scan        Run secret scan on codebase"
	@echo "  docker-build Build Docker image"
	@echo "  docker-run  Run with Docker Compose"
	@echo "  deploy      Deploy to production"
	@echo "  clean       Clean build artifacts"
	@echo "  demo        Run end-to-end demo

setup:
	pip install -r requirements.txt
	python -m gitshield.cli.commands init

test:
	pytest tests/ --cov=gitshield --cov-report=term-missing --cov-fail-under=80

lint:
	python -m ruff check src/ tests/ || true
	python -m flake8 src/ tests/ || true

scan:
	python -m gitshield.cli.commands scan

docker-build:
	docker build -t gitshield:latest .

docker-run:
	docker-compose up -d

deploy:
	docker-compose up -d --build

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache/ build/ dist/ *.egg-info/

demo:
	python -m gitshield.cli.commands scan
	python -m gitshield.cli.commands report --format json --output report.json
	python -m gitshield.cli.commands alert --channel console