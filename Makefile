PY ?= python3
ES ?= http://localhost:9200

.PHONY: demo up seed kibana hunt test down reset

demo: up seed kibana hunt   ## full lab: stack + attack + detections + report

up:
	@test -f .env || cp .env.example .env
	docker compose up -d --wait

seed:
	$(PY) -m lab --es $(ES) seed

kibana:
	$(PY) -m lab kibana

hunt:
	$(PY) -m lab --es $(ES) hunt

test:
	$(PY) -m pytest -q

down:
	docker compose down

reset:
	docker compose down -v
