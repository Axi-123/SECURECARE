"""End-to-end HTTPS tests with isolated SQLite, replicas and generated identities."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from http.cookies import SimpleCookie
from ipaddress import ip_address
import json
import secrets
import socket
import ssl
import threading
import time

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from securecare_api.main import app
from securecare_api.security import COOKIE
from securecare_core import auth_mgr, database, cloud_adapter, get_db_connection
from securecare_core.cloud_storage import CloudStorageAdapter


def tls_files(root):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    pem = root / "server.pem"
    private = root / "server.key"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return pem, private


class Client:
    def __init__(self, port, context):
        self.port = port
        self.context = context
        self.token = ""

    def call(self, method, path, body=None, status=200, guard=True):
        headers = {"Content-Type": "application/json"}
        if guard:
            headers["X-SecureCare-Request"] = "1"
        if self.token:
            headers["Cookie"] = f"{COOKIE}={self.token}"
        if not path.startswith(("/docs", "/openapi", "/health")):
            path = "/api/v1" + path
        with closing(HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=10)) as conn:
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            data = response.read()
            assert response.status == status, (method, path, response.status)
            if response.getheader("Set-Cookie"):
                morsel = SimpleCookie(response.getheader("Set-Cookie"))[COOKIE]
                assert morsel["secure"] and morsel["httponly"] and morsel["samesite"] == "strict"
                self.token = morsel.value
            if path == "/docs":
                return data.decode()
            result = json.loads(data)
            if status >= 400:
                assert set(result) == {"error"}
            return result


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    adapter = CloudStorageAdapter(tmp_path / "replicas")
    monkeypatch.setattr(cloud_adapter, "cloud_dirs", adapter.cloud_dirs)
    pem, key = tls_files(tmp_path)
    context = ssl.create_default_context(cafile=str(pem))
    config = uvicorn.Config(app, ssl_keyfile=str(key), ssl_certfile=str(pem), log_level="error")
    server = uvicorn.Server(config)
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(.025)
            assert server.started
            def client():
                return Client(port, context)
            yield client
        finally:
            server.should_exit = True
            thread.join(10)
            assert not thread.is_alive()


def account(api, role, name):
    pwd = secrets.token_urlsafe()
    identity = auth_mgr.create_user(name, pwd, role, name, f"{name}@example.test")
    client = api()
    client.call("POST", "/auth/login", {"username": name, "password": pwd})
    code = auth_mgr.get_current_totp(identity["totp_secret"])
    profile = client.call("POST", "/auth/mfa", {"code": code})
    assert set(profile) == {"username", "role", "full_name"}
    return client


def test_sessions_and_contract(api):
    c = api()
    assert c.call("GET", "/health") == {"status": "ok"}
    assert "Swagger UI" in c.call("GET", "/docs")
    assert "/api/v1/access-requests" in c.call("GET", "/openapi.json")["paths"]
    c.call("GET", "/records", status=401)
    c.call("POST", "/auth/login", {}, status=403, guard=False)
    assert c.call("POST", "/auth/login", {"password": "private"}, status=422) == {"error": "Invalid request"}
    pwd = secrets.token_urlsafe()
    u = auth_mgr.create_user("sam", pwd, "Patient", "Sam", "sam@example.test")
    login = {"username": "sam", "password": pwd}
    c.call("POST", "/auth/login", {**login, "password": "wrong"}, status=401)
    c.call("POST", "/auth/login", login)
    pending = c.token
    c.call("GET", "/auth/me", status=401)
    code = {"code": auth_mgr.get_current_totp(u["totp_secret"])}
    c.call("POST", "/auth/mfa", code)
    active = c.token
    assert active != pending and c.call("GET", "/auth/me")["role"] == "Patient"
    c.call("POST", "/auth/logout")
    c.token = active
    c.call("GET", "/auth/me", status=401)
    c.token = pending
    c.call("POST", "/auth/mfa", code, status=401)
    c.call("POST", "/auth/login", login)
    c.call("POST", "/auth/mfa", code, status=401)
    c.call("POST", "/auth/login", login)
    with closing(get_db_connection()) as db, db:
        db.execute("UPDATE api_sessions SET expires=0")
    c.call("POST", "/auth/mfa", code, status=401)


def test_clinical_authorization(api):
    author = account(api, "Provider", "alice")
    consult = account(api, "Provider", "ben")
    patient = account(api, "Patient", "pat")
    other = account(api, "Patient", "tom")
    body = dict(patient_id="pat", patient_name="Pat", title="Visit", diagnosis="Example",
                record_type="Cardiology", clinical_data={"patient_name": "Pat"})
    rid = author.call("POST", "/records", body, 201)["record_id"]
    route = "/records/" + rid
    assert patient.call("GET", route)["payload"]["title"] == "Visit"
    assert "encrypted_dek_b64" not in author.call("GET", "/records")[0]
    assert other.call("GET", "/records") == []
    other.call("GET", route, status=403)
    consult.call("GET", route, status=403)
    assert consult.call("GET", "/records") == []
    grant = dict(provider_id="ben", record_type="Cardiology")
    patient.call("POST", "/consents", {**grant, "patient_id": "tom"}, 422)
    cid = patient.call("POST", "/consents", grant, 201)["consent_id"]
    assert len(patient.call("GET", "/consents")) == 1
    assert len(patient.call("GET", "/providers")) == 2
    other.call("DELETE", "/consents/" + cid, status=404)
    consult.call("GET", route)
    patient.call("DELETE", "/consents/" + cid)
    consult.call("GET", route, status=403)
    body = dict(record_id=rid, patient_id="pat", purpose="Consult")
    consult.call("POST", "/access-requests", {**body, "patient_id": "tom"}, 404)
    req = consult.call("POST", "/access-requests", body, 201)["request_id"]
    assert patient.call("GET", "/access-requests")[0]["request_id"] == req
    assert consult.call("GET", "/access-requests")[0]["request_id"] == req
    other.call("PATCH", "/access-requests/" + req, {"approved": True}, 404)
    patient.call("PATCH", "/access-requests/" + req, {"approved": True})
    consult.call("GET", route)
    assert any(e["action"] == "READ_RECORD_SUCCESS" for e in patient.call("GET", "/audit"))
    assert all(e["user_id"] == "tom" for e in other.call("GET", "/audit"))
    consult.call("GET", "/cloud/nodes")
    consult.call("GET", "/audit/integrity", status=403)


def test_research_and_operations(api):
    admin = account(api, "Administrator", "admin")
    researcher = account(api, "Researcher", "research")
    provider = account(api, "Provider", "doctor")
    body = dict(patient_id="private-id", patient_name="Private Name", title="Report",
                record_type="Cardiology", diagnosis="Private Name (ICD-10: I10)",
                clinical_data={"notes": "Private Name", "age": 32, "nested": {"email": "private"}})
    rid = provider.call("POST", "/records", body, 201)["record_id"]
    for client in (admin, researcher):
        client.call("GET", "/records/" + rid, status=403)
    for path in ("/research/dataset", "/research/export"):
        rows = researcher.call("GET", path)
        assert rows[0]["age_group"] == "30-39" and rows[0]["diagnosis_code"] == "I10"
        assert "private" not in json.dumps(rows).lower()
    assert researcher.call("GET", "/research/analytics") == {"Cardiology": 1}
    researcher.call("GET", "/users", status=403)
    assert all(set(u) == {"username", "role", "full_name", "email", "is_active", "mfa_enabled"}
               for u in admin.call("GET", "/users"))
    simulated = admin.call("POST", "/threats/simulate", {"scenario": "failed_logins"})
    aid = simulated["alert"]["alert_id"]
    admin.call("POST", "/threats/" + aid + "/resolve")
    assert admin.call("GET", "/threats")[0]["status"] == "RESOLVED"
    provider.call("PATCH", "/cloud/nodes/AWS%20S3", {"status": "OFFLINE"}, 403)
    admin.call("PATCH", "/cloud/nodes/AWS%20S3", {"status": "OFFLINE"})
    assert provider.call("GET", "/records/" + rid)["failed_over"]
    assert admin.call("GET", "/audit")
    assert admin.call("POST", "/audit/simulate/0")["detected_by_chain"]
    assert admin.call("GET", "/audit/integrity")["valid"]
    report = admin.call("GET", "/compliance")
    assert report["chain_intact"] and report["records_secured"] == 1
    controls = {c["title"]: c for c in report["hipaa_controls"]}
    assert "1 of 1" in controls["Encryption and Decryption"]["evidence"]
    assert controls["Transmission & Storage Security"]["status"] == "UNASSESSED"
    with closing(get_db_connection()) as db, db:
        db.execute("UPDATE records SET auth_tag_b64=''")
    report = admin.call("GET", "/compliance")
    assert report["records_secured"] == 0
    assert any(c["status"] == "REVIEW" and "0 of 1" in c["evidence"] for c in report["hipaa_controls"])

def test_account_state_and_login_limits(api):
    client = account(api, "Patient", "subject")
    with closing(get_db_connection()) as db, db:
        db.execute("UPDATE users SET is_active=0 WHERE username='subject'")
    client.call("GET", "/auth/me", status=401)
    with closing(get_db_connection()) as db, db:
        db.execute("UPDATE users SET is_active=1 WHERE username='subject'")
        db.execute("UPDATE api_sessions SET expires=0")
    client.call("GET", "/auth/me", status=401)
    for _ in range(12):
        client.call("POST", "/auth/login", {"username": "absent", "password": "invalid"}, 401)
    client.call("POST", "/auth/login", {"username": "absent", "password": "invalid"}, 429)


def test_lab_pilot(api):
    from datetime import date
    patient = account(api, "Patient", "patient_demo")
    doctors = [account(api, "Provider", name) for name in ("docone", "doctwo")]
    office = account(api, "Administrator", "office")
    scientist = account(api, "Researcher", "research_demo")
    other = account(api, "Researcher", "otheruser")
    care = dict(purpose="care", patient="patient_demo")
    study = dict(purpose="study")
    package = "/pilot/package"
    doctors[0].call("POST", package, care, 403)
    scientist.call("POST", package, study, 403)
    patient.call("POST", "/pilot/entry", dict(field="Glucose", value=89))
    queue = office.call("GET", "/pilot")["queue"]
    held = next(r for r in queue if r["issue"] == "Manual entry")
    path = "/pilot/review/" + str(held["id"])
    patient.call("POST", path, dict(action="confirm"), 403)
    office.call("POST", path, dict(action="check"), 409)
    office.call("POST", path, dict(action="confirm"))
    office.call("POST", path, dict(action="check"))
    office.call("POST", path, dict(action="reject"))
    for doctor, name in zip(doctors, ("docone", "doctwo")):
        patient.call("POST", "/pilot/permission", dict(purpose="care", recipient=name, allowed=True))
        rows = doctor.call("POST", package, care)["values"]
        assert {r["grade"] for r in rows} == {"A","B","C"}
        assert all("warning" in r and "value" not in r for r in rows if r["grade"]=="C")
    approval = dict(researcher="research_demo", ethics=True, hospital=True, basis="consent",
                    expiry=(date.today()+timedelta(days=5)).isoformat(), minimum="B", group_size=3,
                    fields=["Haemoglobin"], patients=["patient_demo","pilot_02","pilot_03"])
    for invalid in [dict(hospital=False), dict(ethics=False), dict(basis="pending"),
                    dict(expiry=date.today().isoformat()), dict(group_size=4), {}]:
        office.call("POST", "/pilot/study", approval | invalid)
        scientist.call("POST", package, study, 403)
    permission = dict(purpose="study", recipient="LAB-01", allowed=True)
    patient.call("POST", "/pilot/permission", permission)
    other.call("POST", package, study, 403)
    result = scientist.call("POST", package, study)
    assert len(result["values"]) == 3
    assert office.call("GET","/pilot")["study"]["fields"] == ["Haemoglobin"]
    assert result["manifest"]["excluded"]["Unchecked"] == 1
    with closing(get_db_connection()) as db:
        count = db.execute("SELECT COUNT(*) FROM pilot_omissions WHERE package=?",
                           (result["package"],)).fetchone()[0]
        assert count == sum(result["manifest"]["excluded"].values())
    for item in result["values"]:
        assert set(item) == {"subject","field","unit","value","date","grade"}
        assert item["grade"] == "A" and item["date"] != date.today().isoformat()
    office.call("POST", "/pilot/study", approval | dict(fields=["Haemoglobin","Glucose"]))
    mixed = scientist.call("POST", package, study)
    assert mixed["manifest"]["excluded"]["Below minimum group size"] == 1
    assert len(mixed["values"]) == 3
    patient.call("POST", "/pilot/permission", permission | dict(allowed=False))
    office.call("POST", "/pilot/study", approval | dict(basis="waiver"))
    scientist.call("POST", package, study, 403)
    assert {n["package"] for n in scientist.call("GET", "/pilot")["notices"]} == {mixed["package"],result["package"]}
    ident = next(r["id"] for r in queue if r["report"]=="LAB-0")
    office.call("POST", f"/pilot/review/{ident}", dict(action="correct", value=13))
    for client in [*doctors, scientist]:
        assert any(n["reason"]=="Replaced" for n in client.call("GET", "/pilot")["notices"])
    assert not other.call("GET", "/pilot")["notices"]
    patient.call("POST", "/pilot/permission", dict(purpose="care",recipient="docone",allowed=False))
    doctors[0].call("POST", package, care, 403)
    assert all(r.get("value") != 12.4 for r in doctors[1].call("POST", package, care)["values"])
