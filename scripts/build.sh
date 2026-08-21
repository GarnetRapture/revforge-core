#!/usr/bin/env bash
set -e

echo "=================================================="
echo " RFC (RevForge Core) Linux / macOS Build Pipeline "
echo "=================================================="

uv run python scripts/build_pipeline.py --all
