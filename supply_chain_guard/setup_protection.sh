#!/bin/bash
# Installs the guard from PyPI and enables it for the current Python environment.
set -e
python -m pip install --quiet supply-chain-guard
python -m supply_chain_guard_cli enable
