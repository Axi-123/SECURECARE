# SecureCare

SecureCare is a local Streamlit application for sharing synthetic healthcare records. Patients manage consent, providers create encrypted records, researchers export de-identified cohorts, and administrators inspect alerts, audit integrity and simulated cloud failover.

## Run locally

Use Python 3.10+ in a virtual environment. From the project root run

```sh
python -m pip install -r requirements.txt
python scripts/init_local.py
python -m streamlit run app.py --server.address 127.0.0.1
```

First launch seeds the demo. The initializer creates an ignored .env with a random 256-bit encryption key and separate passwords and TOTP seeds for four demo accounts. Set SECURECARE_DEMO_HELPERS=false to hide autofill and the demo code display. Enable helpers only on a loopback-only demo. Environment variables override .env values. See [.env.example](.env.example) for the names.

Back up .env privately with the database and storage replicas. Existing records require the original encryption key. For an older installation, encode its effective 32 key bytes as standard Base64 for SECURECARE_MASTER_KEK_B64. Changing environment credentials alone does not rotate existing database accounts.

## Verify and navigate

Run `python -m pytest -q` after local setup. [app.py](app.py) contains the four role views. [securecare_core](securecare_core/) contains the reusable Python services. SQLite and local files simulate persistent multicloud storage. See [framework design](FRAMEWORK.md), [requirements coverage](TRACEABILITY.md) and [migration phases](PLAN.md).

## Local API

Install the dependencies and configure local keys as above. To populate a fresh demo, run `python -m securecare_core.synthetic_data` once. The API can share the existing Streamlit SQLite database. Set SECURECARE_DATA_DIR to use a separate data directory.

Run `python -m uvicorn securecare_api.main:app --host 127.0.0.1 --ssl-keyfile <local-key.pem> --ssl-certfile <local-cert.pem>` with a locally trusted certificate. Open `https://localhost:8000/docs`. Password login creates a five-minute challenge. Completing MFA rotates it into a 30-minute session. Supply the X-SecureCare-Request header with value 1 for writes. The API uses HTTPS-only cookies and never supplies demo autofill or TOTP codes.

## Trusted local HTTPS on Windows

For the React portal in Edge, run these commands from the project root in a normal PowerShell window. This optional setup adds one public development issuer to your Windows user profile. Its signing key exists only during issuance. The 90-day server certificate is valid for `localhost` and `127.0.0.1`. The server key stays under your local application data directory. The launcher continues to bind to loopback.

1. Prepare the certificate and compare the two SHA-256 fingerprints displayed below. Proceed only if they match.

   ```powershell
   python scripts/local_web_cert.py --prepare-trusted
   $tls = Join-Path $env:LOCALAPPDATA 'SecureCare/tls'
   $ca = Join-Path $tls 'localhost-ca.cer'
   (Get-FileHash -LiteralPath $ca -Algorithm SHA256).Hash
   ```

2. Trust that public issuer for your user account and start SecureCare. Windows may display a certificate confirmation. Check the issuer name and fingerprint before accepting. [Windows certificate store commands](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)

   ```powershell
   certutil -user -addstore Root $ca
   .\Start-SecureCare.ps1 -TrustedLocalHttps
   ```

3. In another PowerShell window run `(Invoke-RestMethod https://localhost:8000/health).status`. Expect `ok` with normal certificate validation enabled. Open `https://localhost:8000` in Edge. If trust is restricted by organizational policy, ask the workstation administrator for an approved localhost certificate.

To remove trust, stop the server and run the following in PowerShell. Removal targets the exact public issuer by thumbprint. For renewal, remove the old trust entry, rename the old TLS directory, and repeat the setup.

```powershell
$tls = Join-Path $env:LOCALAPPDATA 'SecureCare/tls'
$issuer = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $tls 'localhost-ca.cer'))
certutil -user -delstore Root $issuer.Thumbprint
Test-Path -LiteralPath "Cert:\CurrentUser\Root\$($issuer.Thumbprint)"  # Expect False
```
