PY ?= python3
SUDO ?= sudo

.PHONY: all build fetch-sigma synth campaign import-campaign evaluate report reproduce test lint clean

all: build

build:
	$(MAKE) -C sensors/linux-ebpf
	$(MAKE) -C stubs

fetch-sigma:
	sh scripts/fetch_sigma.sh .cache/sigma

synth: fetch-sigma
	$(PY) -m sigmawitness synth --sigma .cache/sigma --out results/witnesses.json

# needs root: executes every witness under the audit and eBPF sensors
campaign: build synth
	$(SUDO) $$(command -v $(PY)) -m sigmawitness campaign --witnesses results/witnesses.json --out results/campaign --require-sensors

# use a campaign measured by CI instead: make import-campaign ZIP=campaign.zip (artifact of the "campaign" job)
import-campaign:
	$(PY) scripts/import_campaign.py $(ZIP) results/campaign
	$(MAKE) evaluate report

evaluate: fetch-sigma
	$(PY) -m sigmawitness evaluate --sigma .cache/sigma --campaign results/campaign --out results

report:
	$(PY) -m sigmawitness report --results results --figures docs/figures --doc docs/RESULTS.md --sync-docs

# re-derive every number from the committed campaign data (no root needed)
reproduce: synth evaluate report

test:
	$(PY) -m pytest -q

lint:
	ruff check src tests

clean:
	$(MAKE) -C sensors/linux-ebpf clean
	$(MAKE) -C stubs clean
