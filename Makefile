PYTHON ?= .venv/bin/python
COMPOSE = docker compose --env-file .state/dev.env

.PHONY: setup test up demo demo-saml down

setup:
	python3 -m venv .venv
	$(PYTHON) -m pip install -r requirements-dev.txt

test:
	$(PYTHON) -m pytest -q

up:
	$(PYTHON) -m scripts.setup prepare
	$(COMPOSE) up -d --build
	$(PYTHON) -m scripts.setup configure-saml

demo:
	$(PYTHON) -m scripts.demo

demo-saml:
	$(PYTHON) -m scripts.demo --saml

down:
	$(COMPOSE) down
