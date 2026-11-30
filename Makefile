PY ?= .venv/bin/python
SHERLOG ?= .venv/bin/sherlog

.PHONY: install data test lint demo eval serve

install:
	python3 -m venv .venv
	.venv/bin/pip install -q -e '.[dev]'

data:
	$(SHERLOG) generate-data

test:
	$(PY) -m pytest -q

lint:
	.venv/bin/ruff check src tests
	.venv/bin/mypy src

demo: data
	$(SHERLOG) investigate 01-bad-deploy --provider offline --auto-approve

eval: data
	$(SHERLOG) eval --fail-under 0.9

serve:
	$(SHERLOG) serve
