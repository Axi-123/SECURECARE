# SecureCare

**A healthcare information exchange prototype built with React, TypeScript, FastAPI and Python.** SecureCare lets patients decide who can read a clinical record and lets reviewers trace how individual lab results reach a study.

[Watch the 3-minute demo](https://axi-123.github.io/SECURECARE/demo/) · [Open the live app](https://securecare-production.up.railway.app/) · [Explore the architecture](https://securecare-production.up.railway.app/architecture) · [Read the transcript](docs/demo/transcript.md)

[![SecureCare narrated walkthrough, featuring the patient dashboard](docs/demo/poster.jpg)](https://axi-123.github.io/SECURECARE/demo/)

The video and source are public. The four portals require a demo account and a time-based second factor. The hosted service may sleep when idle or pause at its usage limit. The [MP4](docs/demo/SecureCare-demo.mp4) remains available independently.

> **Academic demonstration only.** All people and clinical data are synthetic. Never enter real patient information. Cloud nodes are simulated, and control checks do not establish regulatory compliance.

## What to look for

| Role | Example workflow | Video |
| --- | --- | --- |
| Patient | Review a cardiology encounter, inspect access history and manage consent by specialty. | [00:25](https://axi-123.github.io/SECURECARE/demo/SecureCare-demo.mp4#t=25) |
| Provider | Open an authorized profile, prepare an encounter and share a permission-checked record link. | [00:53](https://axi-123.github.io/SECURECARE/demo/SecureCare-demo.mp4#t=53) |
| Researcher | Filter a cohort, compare distributions and request a verified lab package. | [01:20](https://axi-123.github.io/SECURECARE/demo/SecureCare-demo.mp4#t=80) |
| Administrator | Inspect incidents, verify audit integrity and review simulated storage nodes. | [01:46](https://axi-123.github.io/SECURECARE/demo/SecureCare-demo.mp4#t=106) |

## Architecture

```mermaid
flowchart TD
    A["Browser · React + TypeScript"] -->|HTTPS| B["FastAPI · same origin"]
    B --> C["Session and MFA checks"]
    C --> D["Role, ownership and consent"]
    D --> E["securecare_core · Python"]
    F["Local Streamlit fallback"] --> E
    E --> G["SQLite · users, permissions, releases and audit"]
    E --> H["Encrypted record files · simulated replicas"]
    E --> I["Threat analysis and control evidence"]
```

1. **Identity.** A password starts a short-lived challenge. TOTP completes login and rotates the session. The browser receives a secure, HTTP-only cookie. FastAPI derives identity from that session.
2. **Access.** The server checks role and record scope. Copying a link does not transfer authorization. Patients can revoke future access.
3. **Protection.** AES-256-GCM protects clinical payloads with per-record data keys. A separate master key wraps those keys. A hash-linked audit ledger supports integrity checks.
4. **Deployment.** The full site and API share a Railway HTTPS origin and a persistent volume. GitHub Pages serves a separate public preview and the narrated video. The current hosted release uses an independently verified bundle from commit `fa2ab16`. A push to main does not update that running service.

### Lab exchange pilot

The pilot has its own permissions and study release rules, separate from ordinary encounter exports. The administrator acts as the records and research offices for the simulation.

| Grade | Meaning | Eligible use |
| --- | --- | --- |
| A | Matched, checked lab result | Authorized care and approved studies |
| B | Matched, manually checked value | Authorized care and studies permitting B |
| C | Matched, unchecked value | Authorized clinical review with a warning |
| D | Match pending | Staff review only |
| X | Rejected | Excluded from releases |

A study requires a designated researcher, ethics and hospital approval, a valid time window, consent or an approved waiver, approved fields and subjects, and enough distinct subjects per field. The service codes subjects and shifts dates. It links packages to value versions, records omission reasons and issues notices after corrections or withdrawal. It cannot recall previous downloads.

![Lab pilot technical architecture](frontend/public/assets/securecare-v2.png)

## Run the full application locally

Use Python 3.11, Node.js 22 and PowerShell on Windows. Start in a fresh clone.

```powershell
git clone https://github.com/Axi-123/SECURECARE.git
Set-Location SECURECARE
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
npm.cmd --prefix frontend ci
.\Start-SecureCare.ps1
```

Open [the local application](https://localhost:8000/) or [Swagger](https://localhost:8000/docs). The launcher creates local configuration on first use, builds the frontend, seeds a fresh database and starts loopback HTTPS. See the trust instructions below for a locally trusted certificate.

The demo usernames are `patient_demo`, `provider_demo`, `researcher_demo` and `admin_demo`. For your own local installation use the corresponding generated password and enroll the matching TOTP seed in an authenticator privately. The hosted installation uses independent credentials. Never publish the configuration, runtime data or MFA codes.

## Verification

```powershell
python -m pytest -q
npm.cmd --prefix frontend run typecheck
npm.cmd --prefix frontend run build
npm.cmd --prefix frontend install --no-save --package-lock=false playwright
python scripts/browser_smoke.py
```

The browser test uses installed Microsoft Edge, a temporary HTTPS server and disposable identities. The API suite covers session security, authorization, consent, study scope and correction notices. See [test evidence](TRACEABILITY.md) and the [project plan](PLAN.md).

| Location | Responsibility |
| --- | --- |
| [frontend/src](frontend/src/) | Public pages, portal navigation, forms and visualizations |
| [securecare_api](securecare_api/) | Session security, API schemas, workflows and web entry point |
| [securecare_core](securecare_core/) | Data access, cryptography, consent, provenance and monitoring |
| [tests](tests/) | Framework and HTTPS integration tests |
| [docs/demo](docs/demo/) | Narrated screen walkthrough, English captions and transcript |

## Optional Streamlit fallback

To use the original local Python interface, run the following in the same environment.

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
