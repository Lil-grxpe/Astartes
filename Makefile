SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help test test-mcp lint isolation reference bench eval reproduce-case

help:
	@printf '%s\n' \
		'Cibles Jedi :' \
		'  make test                         Tests des moteurs (npm test)' \
		'  make test-mcp                     Tests du serveur MCP (npm run test:mcp)' \
		'  make lint                         Vérification TypeScript (npm run lint)' \
		'  make isolation                    Tests d’isolation (npm run test:isolation)' \
		'  make reference                    Vérifie REFERENCE.md (npm run reference:check)' \
		'  make bench                        Benchmark si le script npm existe (npm run --if-present bench)' \
		'  make eval                         Évalue les trajectoires vérifiées (npm run cli -- re-eval)' \
		'  make reproduce-case ID=<cas>      Rejoue un cas de reproduction (script dédié)'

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

bench:
	npm run --if-present bench

eval:
	npm run cli -- re-eval

reproduce-case:
	@if [ -z "$(ID)" ]; then \
		echo "Usage: make reproduce-case ID=<identifiant-du-cas>" >&2; \
		exit 2; \
	fi
	@if [ -f scripts/reproduce-case.sh ]; then \
		bash scripts/reproduce-case.sh "$(ID)"; \
	elif [ -f scripts/reproduce-case.mjs ]; then \
		node scripts/reproduce-case.mjs "$(ID)"; \
	else \
		echo "Erreur : aucun script de reproduction trouvé (scripts/reproduce-case.sh). La cible reproduce-case n'est pas encore disponible pour ID=$(ID)." >&2; \
		exit 1; \
	fi
