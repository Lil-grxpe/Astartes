SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help test test-mcp lint isolation reference eval

help:
	@printf '%s\n' \
		'Cibles Jedi :' \
		'  make test         Tests des moteurs (npm test)' \
		'  make test-mcp     Tests du serveur MCP (npm run test:mcp)' \
		'  make lint         Vérification TypeScript (npm run lint)' \
		'  make isolation    Tests d’isolation (npm run test:isolation)' \
		'  make reference    Vérifie REFERENCE.md (npm run reference:check)' \
		'  make eval         Évalue les trajectoires vérifiées (npm run cli -- re-eval)'

test:
	npm test

test-mcp:
	npm run test:mcp

lint:
	npm run lint

isolation:
	npm run test:isolation

reference:
	npm run reference:check

eval:
	npm run cli -- re-eval
