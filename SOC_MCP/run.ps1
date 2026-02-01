$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path (Split-Path -Parent $RootDir) ".venv"

Write-Host "[SOC_MCP] Root: $RootDir"
Write-Host "[SOC_MCP] Venv: $VenvDir"

$PythonCmd = "python"
if (-not (Get-Command $PythonCmd -ErrorAction SilentlyContinue)) {
    $PythonCmd = "py"
}

if (-not (Get-Command $PythonCmd -ErrorAction SilentlyContinue)) {
    Write-Error "Python is required but not found."
    exit 1
}

if (-not (Test-Path $VenvDir)) {
    Write-Host "[SOC_MCP] Creating virtual environment..."
    & $PythonCmd -m venv $VenvDir
}

Write-Host "[SOC_MCP] Activating virtual environment..."
& "$VenvDir\Scripts\Activate.ps1"

Write-Host "[SOC_MCP] Installing/upgrading dependencies..."
python -m pip install --upgrade pip
python -m pip install --upgrade -r (Join-Path $RootDir "requirements.txt")

$env:PYTHONPATH = $RootDir

Write-Host "[SOC_MCP] Starting MCP server..."
python (Join-Path $RootDir "src\server.py") @args
