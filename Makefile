tables:
	python3 scripts/make_tables.py

experiments:
	bash scripts/run_experiments.sh

quick:
	QUICK=1 bash scripts/run_experiments.sh

dpu:
	bash dpu/scripts/run_dpu.sh

.PHONY: tables experiments quick dpu
