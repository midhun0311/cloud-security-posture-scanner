<#
.SYNOPSIS
    CSPM Scanner - PowerShell Task Automation
.DESCRIPTION
    Provides common development and deployment tasks for the CSPM scanner.
    Run with: .\tasks.ps1 <task-name>
.EXAMPLE
    .\tasks.ps1 install
    .\tasks.ps1 test
    .\tasks.ps1 demo
    .\tasks.ps1 build
#>

param(
    [Parameter(Mandatory=$true, Position=0)]
    [ValidateSet('install', 'test', 'lint', 'format', 'typecheck', 'security', 'demo', 'serve', 'scan', 'seed', 'build', 'docker-build', 'docker-run', 'clean', 'ci')]
    [string]$Task,

    [string[]]$Args = @()
)

$ErrorActionPreference = "Stop"

function Write-Header {
    param([string]$Message)
    Write-Host "`n=== $Message ===" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "✓ $Message" -ForegroundColor Green
}

function Write-Error {
    param([string]$Message)
    Write-Host "✗ $Message" -ForegroundColor Red
}

function Run-Command {
    param([string]$Command, [string]$Description = "")
    if ($Description) { Write-Host "`n> $Description" -ForegroundColor Yellow }
    Write-Host "  $Command" -ForegroundColor Gray
    $result = Invoke-Expression $Command
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Command failed with exit code $LASTEXITCODE"
        exit $LASTEXITCODE
    }
    return $result
}

# Ensure we're in the project root
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $projectRoot

switch ($Task) {
    'install' {
        Write-Header "Installing dependencies"
        Run-Command "pip install --upgrade pip"
        Run-Command "pip install -e '.[dev]'" "Install package with dev dependencies"
        Write-Success "Dependencies installed"
    }

    'test' {
        Write-Header "Running tests"
        Run-Command "pytest tests -v --tb=short --cov=cspm --cov-report=term-missing" "Run pytest with coverage"
        Write-Success "All tests passed"
    }

    'lint' {
        Write-Header "Running Ruff linter"
        Run-Command "ruff check ." "Check for linting issues"
        Write-Success "Linting passed"
    }

    'format' {
        Write-Header "Formatting code with Ruff"
        Run-Command "ruff format ." "Auto-format code"
        Write-Success "Formatting complete"
    }

    'typecheck' {
        Write-Header "Running MyPy type checker"
        Run-Command "mypy cspm --ignore-missing-imports" "Type check source code"
        Write-Success "Type checking passed"
    }

    'security' {
        Write-Header "Running security checks"
        Run-Command "bandit -r cspm -x tests" "Run Bandit security linter"
        Run-Command "pip-audit --desc" "Audit dependencies for vulnerabilities"
        Write-Success "Security checks complete"
    }

    'demo' {
        Write-Header "Running CSPM Demo (moto simulation)"
        Run-Command "python -m cspm demo" "Seed environment and run scan"
        Write-Success "Demo complete"
    }

    'demo-localstack' {
        Write-Header "Running CSPM Demo with LocalStack"
        Write-Host "Note: Ensure LocalStack is running on localhost:4566" -ForegroundColor Yellow
        Run-Command "python -m cspm demo --endpoint http://localhost:4566" "Seed LocalStack and run scan"
        Write-Success "LocalStack demo complete"
    }

    'serve' {
        Write-Header "Starting CSPM API Server"
        Write-Host "Dashboard will be available at http://localhost:8000" -ForegroundColor Green
        Write-Host "Press Ctrl+C to stop" -ForegroundColor Yellow
        Run-Command "python -m cspm serve --reload" "Start FastAPI server with auto-reload"
    }

    'scan' {
        Write-Header "Running security scan"
        $envArg = if ($Args) { $Args -join ' ' } else { "--env simulated --format table" }
        Run-Command "python -m cspm scan $envArg" "Run scan with provided arguments"
        Write-Success "Scan complete"
    }

    'seed' {
        Write-Header "Seeding simulated environment"
        $endpoint = if ($Args) { $Args[0] } else { "" }
        $endpointArg = if ($endpoint) { "--endpoint $endpoint" } else { "" }
        Run-Command "python -m cspm demo --seed-only $endpointArg" "Seed test resources only"
        Write-Success "Seeding complete"
    }

    'build' {
        Write-Header "Building package"
        Run-Command "pip install --upgrade build"
        Run-Command "python -m build" "Build wheel and sdist"
        Write-Success "Build complete - check dist/"
    }

    'docker-build' {
        Write-Header "Building Docker image"
        Run-Command "docker build -t cspm:latest ." "Build Docker image"
        Write-Success "Docker image built: cspm:latest"
    }

    'docker-run' {
        Write-Header "Running Docker container"
        Write-Host "API will be available at http://localhost:8000" -ForegroundColor Green
        Run-Command "docker run --rm -p 8000:8000 cspm:latest serve --host 0.0.0.0 --port 8000"
    }

    'clean' {
        Write-Header "Cleaning build artifacts"
        Remove-Item -Recurse -Force .\dist -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force .\build -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force .\*.egg-info -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force .\.pytest_cache -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force .\.mypy_cache -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force .\.ruff_cache -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force .\htmlcov -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force .\.coverage -ErrorAction SilentlyContinue
        Get-ChildItem -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Get-ChildItem -Recurse -Filter "*.pyc" | Remove-Item -Force -ErrorAction SilentlyContinue
        Write-Success "Clean complete"
    }

    'ci' {
        Write-Header "Running full CI pipeline locally"
        & $MyInvocation.MyCommand.Definition install
        & $MyInvocation.MyCommand.Definition lint
        & $MyInvocation.MyCommand.Definition format
        & $MyInvocation.MyCommand.Definition typecheck
        & $MyInvocation.MyCommand.Definition security
        & $MyInvocation.MyCommand.Definition test
        Write-Success "Full CI pipeline passed!"
    }

    default {
        Write-Error "Unknown task: $Task"
        exit 1
    }
}