# Windows 10/11 PowerShell One-Click Build Pipeline
$ErrorActionPreference = "Stop"

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " RFC (RevForge Core) Windows 10/11 Build Pipeline " -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

uv run python scripts/build_pipeline.py --all
