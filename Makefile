tables:
	python3 scripts/make_tables.py
	python3 scripts/make_cedar_table.py --res data/cedar --out tables

experiments:
	bash scripts/run_experiments.sh

quick:
	QUICK=1 bash scripts/run_experiments.sh

dpu:
	bash dpu/scripts/run_dpu.sh

cedar:
	bash baselines/cedar/run_cedar.sh

.PHONY: tables experiments quick dpu cedar
