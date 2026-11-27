param([ValidateRange(1,65535)][int]$Port = 8000, [switch]$TrustedLocalHttps)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $tlsDirectory = Join-Path $PSScriptRoot 'data/tls'
    if ($TrustedLocalHttps) {
        $tlsDirectory = Join-Path $env:LOCALAPPDATA 'SecureCare/tls'
        $issuerPath = Join-Path $tlsDirectory 'localhost-ca.cer'
        if (-not (Test-Path -LiteralPath $issuerPath)) { throw 'Prepare local HTTPS trust using the instructions in README.md.' }
        $issuer = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($issuerPath)
        if ($issuer.NotAfter -le (Get-Date)) { throw 'Local issuer has expired. Follow the README renewal steps.' }
        if (-not (Test-Path -LiteralPath "Cert:\CurrentUser\Root\$($issuer.Thumbprint)")) {
            throw 'The local issuer is missing from your current-user trust store. See README.md.'
        }
    }
    if (-not (Test-Path frontend/node_modules)) {
        npm.cmd --prefix frontend install --no-audit --no-fund
        if ($LASTEXITCODE) { throw 'Frontend dependency installation failed.' }
    }
    npm.cmd --prefix frontend run build
    if ($LASTEXITCODE) { throw 'Frontend build failed.' }
    python scripts/init_local.py
    if ($LASTEXITCODE) { throw 'Local configuration failed.' }
    python -m securecare_core.synthetic_data
    if ($LASTEXITCODE) { throw 'Synthetic data initialization failed.' }
    if (-not $TrustedLocalHttps) {
        python scripts/local_web_cert.py
        if ($LASTEXITCODE) { throw 'Local certificate initialization failed.' }
    }
    Write-Host "SecureCare is starting at https://localhost:$Port (local development certificate)."
    python -m uvicorn securecare_api.web:app --host 127.0.0.1 --port $Port --ssl-certfile (Join-Path $tlsDirectory 'localhost.pem') --ssl-keyfile (Join-Path $tlsDirectory 'localhost.key')
    if ($LASTEXITCODE) { throw 'SecureCare server exited with an error.' }
} finally {
    Pop-Location
}
