# SMAHG XDR-DFIR — developer commands
# Set PY to your venv python, e.g. `make PY=.venv/Scripts/python.exe run-backend` on Windows,
# or `make PY=.venv/bin/python run-backend` on Linux/macOS.

PY ?= python

.PHONY: backend-install backend-run backend-test frontend-install frontend-run frontend-build test

backend-install:
	$(PY) -m pip install -r backend/requirements.txt

backend-run:
	cd backend && $(PY) -m uvicorn app.main:app --reload --port 8000

backend-test:
	cd backend && $(PY) -m pytest -q

frontend-install:
	cd frontend && npm install

frontend-run:
	cd frontend && npm run dev

frontend-build:
	cd frontend && npm run build

test: backend-test