# Techbox Relay Worker — Quickstart launcher for Windows
param(
  [string]$ConfigPath = "$env:USERPROFILE\.techbox-relay\worker.config.json"
)
$ErrorActionPreference = "Stop"

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
  Write-Error "Can cai dat Python 3.11+ truoc khi chay (https://www.python.org/downloads/)."
}

$dir = Split-Path -Parent $ConfigPath
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

if (-not (Test-Path $ConfigPath)) {
  Copy-Item "$PSScriptRoot\worker.config.example.json" $ConfigPath
  Write-Host "Da tao file cau hinh mau tai: $ConfigPath" -ForegroundColor Yellow
  Write-Host "1. Dang ky / dang nhap tai https://mcp.techboxcorp.id.vn/register (tang 24h dung thu)"
  Write-Host "2. Vao Bang dieu khien (/dashboard) -> Tao PC de lay PC ID va Worker Token"
  Write-Host "3. Dan worker_id, token va thu muc du an (allowed_roots) vao $ConfigPath"
  Write-Host "4. Chay lai: .\install.ps1"
  exit 0
}

Write-Host "Dang khoi dong Techbox Relay Worker..." -ForegroundColor Green
python "$PSScriptRoot\worker.py" --config "$ConfigPath"
