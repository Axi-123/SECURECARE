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
