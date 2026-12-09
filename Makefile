.PHONY: install scorecard test lint

install:
	pip install -e ".[dev]"

scorecard:
	redteam --out reports

test:
	pytest -q

lint:
	ruff check src tests
	mypy src --ignore-missing-imports
