.PHONY: install dev test lint docker-up docker-down migrate seed benchmark clean

# Install dependencies
install:
	python -m venv venv
	venv/bin/pip install --upgrade pip
	venv/bin/pip install -r requirements.txt

# Run dev server with hot reload
dev:
	uvicorn src.main:app --reload --host 0.0.0.0 --port 8000 --log-level debug

# Run all tests
test:
	pytest tests/ -v --tb=short --asyncio-mode=auto

# Run linting
lint:
	python -m ruff check src/ tests/
	python -m mypy src/ --ignore-missing-imports

# Docker operations
docker-up:
	docker-compose up -d --build

docker-down:
	docker-compose down

docker-logs:
	docker-compose logs -f app

# Database migrations
migrate:
	alembic upgrade head

migrate-create:
	alembic revision --autogenerate -m "$(msg)"

migrate-down:
	alembic downgrade -1

# Seed database with device inventory
seed:
	python scripts/seed_devices.py

# Simulate drift events
simulate:
	python scripts/simulate_drift.py

# Run performance benchmark
benchmark:
	python scripts/run_benchmark.py

# Clean build artifacts
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete
	find . -name "*.pyo" -delete
	rm -rf dist/ build/ *.egg-info/
