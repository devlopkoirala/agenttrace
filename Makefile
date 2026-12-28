.PHONY: doctor up down run campaign dataset train eval demo test results-table

PYTHON ?= python3
CONFIG ?= harness/configs/jan.yaml
TASK   ?=
MODEL  ?=

doctor:
	$(PYTHON) scripts/doctor.py

up:
	docker compose -f docker/docker-compose.yml up -d --build

down:
	docker compose -f docker/docker-compose.yml down -v

run:
	$(PYTHON) -m harness.orchestrator --task "$(TASK)" --model "$(MODEL)"

campaign:
	$(PYTHON) -m harness.orchestrator --config "$(CONFIG)"

dataset:
	$(PYTHON) -m harness.labeller --build-parquet

train:
	$(PYTHON) -m models.train --config "$(CONFIG)"

eval:
	$(PYTHON) -m eval.make_report

demo:
	$(PYTHON) -m uvicorn dashboard.app:app --host 0.0.0.0 --port 8000

test:
	$(PYTHON) -m pytest

results-table:
	$(PYTHON) scripts/results_table.py
