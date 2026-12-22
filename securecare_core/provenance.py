"""Plan v2 synthetic lab pilot. Its values never enter the legacy encounter export."""
from collections import Counter
from contextlib import closing, contextmanager
from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
import json
import uuid

from .audit import audit_ledger
from .config import MASTER_KEY
from .crypto import crypto_mgr
from .database import get_db_connection

FIELDS = {"Haemoglobin": "g/dL", "Glucose": "mg/dL"}
STUDY = "LAB-01"
PATIENTS = ("patient_demo", "pilot_02", "pilot_03")


def initialize():
    with closing(get_db_connection()) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS pilot_values (
          id INTEGER PRIMARY KEY, report TEXT, patient TEXT, source TEXT, matched TEXT,
          field TEXT, envelope TEXT, decision TEXT, issue TEXT, collected TEXT,
          replaces INTEGER UNIQUE REFERENCES pilot_values(id));
        CREATE TABLE IF NOT EXISTS pilot_study (
          id TEXT PRIMARY KEY, researcher TEXT, ethics INTEGER, hospital INTEGER,
          basis TEXT, expiry TEXT, minimum TEXT, group_size INTEGER, fields TEXT, patients TEXT);
        CREATE TABLE IF NOT EXISTS pilot_permissions (
          patient TEXT, purpose TEXT, recipient TEXT, allowed INTEGER,
          PRIMARY KEY(patient,purpose,recipient));
        CREATE TABLE IF NOT EXISTS pilot_releases (
          package TEXT PRIMARY KEY, recipient TEXT, purpose TEXT, created TEXT, manifest TEXT);
        CREATE TABLE IF NOT EXISTS pilot_links (
          package TEXT REFERENCES pilot_releases(package), value_id INTEGER REFERENCES pilot_values(id),
          PRIMARY KEY(package,value_id));
        CREATE TABLE IF NOT EXISTS pilot_omissions (
          package TEXT REFERENCES pilot_releases(package), value_id INTEGER REFERENCES pilot_values(id),
          reason TEXT, PRIMARY KEY(package,value_id));
        CREATE TABLE IF NOT EXISTS pilot_notices (
          package TEXT, value_id INTEGER, reason TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP,
          PRIMARY KEY(package,value_id,reason));
        """)
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM pilot_values LIMIT 1").fetchone():
            return
        for index, patient in enumerate(PATIENTS):
            add(db, patient, "lab", "confirmed", "checked", "Haemoglobin", 12.4+index, "", "LAB-"+str(index))
        add(db, PATIENTS[0], "patient", "confirmed", "checked", "Glucose", 96, "", "UPLOAD-1")
        add(db, PATIENTS[0], "patient", "confirmed", "unchecked", "Haemoglobin", 12.9, "Visit pending", "UPLOAD-1")
        for i, issue in enumerate(["Name mismatch", "Duplicate", "Poor scan"]):
            add(db, PATIENTS[0], "patient", "suggested", "unchecked", "Glucose", 95+i, issue, "HOLD-"+str(i))
        for patient in PATIENTS[1:]:
            db.execute("INSERT INTO pilot_permissions VALUES (?, 'study', ?, 1)", (patient, STUDY))


def add(db, patient, source, match, decision, field, value, issue, report, replaces=None, collected=None):
    envelope = json.dumps(crypto_mgr.encrypt_envelope({"value": value}))
    db.execute("""INSERT INTO pilot_values(report,patient,source,matched,field,envelope,
                decision,issue,collected,replaces) VALUES (?,?,?,?,?,?,?,?,?,?)""",
               (report, patient, source, match, field, envelope, decision, issue,
                collected or date.today().isoformat(), replaces))


def number(row):
    enc = json.loads(row["envelope"])
    return crypto_mgr.decrypt_envelope(enc["encrypted_payload"], enc["iv_b64"],
                                       enc["auth_tag_b64"], enc["encrypted_dek_b64"])["value"]


def grade(row):
    if row["decision"] == "rejected":
        return "X"
    if row["matched"] != "confirmed":
        return "D"
    if row["decision"] != "checked":
        return "C"
    return "A" if row["source"] == "lab" else "B"


def current(db):
    return db.execute("""SELECT * FROM pilot_values v WHERE NOT EXISTS
        (SELECT 1 FROM pilot_values n WHERE n.replaces=v.id) ORDER BY v.id""").fetchall()


@contextmanager
def transaction(user, event):
    with closing(get_db_connection()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        details = {}
        try:
            yield db, details
        except (PermissionError, ValueError):
            db.rollback()
            audit_ledger.log_event(user["username"], user["role"], event, "PILOT", STUDY, "DENIED")
            raise
        audit_ledger.log_event(user["username"], user["role"], event, "PILOT",
                               details.get("package", STUDY), "SUCCESS", details, connection=db)


def notice(db, value_id, reason, purpose=None, recipient=None):
    db.execute("""INSERT OR IGNORE INTO pilot_notices(package,value_id,reason)
        SELECT l.package,l.value_id,? FROM pilot_links l JOIN pilot_releases r USING(package)
        WHERE l.value_id=? AND (? IS NULL OR r.purpose=?) AND (? IS NULL OR r.recipient=?)""",
        (reason,value_id,purpose,purpose,recipient,recipient))


def review(db, ident, action, value):
    row = next((v for v in current(db) if v["id"] == ident), None)
    if not row or grade(row) == "X":
        raise ValueError("Value is no longer current")
    if action == "confirm":
        db.execute("UPDATE pilot_values SET matched='confirmed' WHERE id=?", (ident,))
    elif action == "check":
        if row["matched"] != "confirmed":
            raise ValueError("Confirm the patient first")
        db.execute("UPDATE pilot_values SET decision='checked', issue='' WHERE id=?", (ident,))
    elif action == "reject":
        db.execute("UPDATE pilot_values SET decision='rejected' WHERE id=?", (ident,))
        notice(db, ident, "Rejected")
    elif action == "correct":
        if value is None or row["matched"] != "confirmed":
            raise ValueError("A confirmed patient and replacement number are required")
        add(db,row["patient"],"staff","confirmed","unchecked",row["field"],value,
            "Correction awaiting check",row["report"],ident,row["collected"])
        notice(db, ident, "Replaced")


def permission(db, patient, purpose, recipient, allowed):
    db.execute("""INSERT INTO pilot_permissions VALUES (?,?,?,?)
                ON CONFLICT(patient,purpose,recipient) DO UPDATE SET allowed=excluded.allowed""",
               (patient,purpose,recipient,allowed))
    if not allowed:
        for row in db.execute("SELECT id FROM pilot_values WHERE patient=?", (patient,)):
            notice(db,row["id"],"Permission withdrawn",purpose,recipient if purpose=="care" else None)


def project(row, purpose):
    output = dict(field=row["field"], unit=FIELDS[row["field"]], grade=grade(row))
    if purpose == "care":
        output.update(report=row["report"],source=row["source"],date=row["collected"],
                      check=row["decision"],patient_match=row["matched"])
        if grade(row) == "C":
            output["warning"] = ("Unchecked correction. Await staff verification." if row["replaces"]
                                 else "Unchecked. Review the original synthetic report entry.")
            output["original_entry"] = number(row)
        else:
            output["value"] = number(row)
    else:
        digest = hmac.digest(MASTER_KEY, f"pilot:{STUDY}:{row['patient']}".encode(), hashlib.sha256)
        shift = (1 + digest[16] % 14) * (1 if digest[17] % 2 else -1)
        output.update(subject=digest[:16].hex(),value=number(row),
                      date=(date.fromisoformat(row["collected"])+timedelta(days=shift)).isoformat())
    return output


def release(db, user, purpose, patient=None):
    recipient = user["username"]
    if purpose == "study":
        study = db.execute("SELECT * FROM pilot_study WHERE id=? AND researcher=?", (STUDY,recipient)).fetchone()
        if not study or not study["ethics"] or not study["hospital"] or study["basis"] not in ("consent","waiver") or study["expiry"] <= date.today().isoformat():
            raise PermissionError("Study approval is incomplete or expired")
        patients, fields = json.loads(study["patients"]), json.loads(study["fields"])
        minimum = study["minimum"]
    else:
        patients, fields, minimum = [patient], FIELDS, "C"
    included, omitted, exclusions = [], Counter(), []
    for row in current(db):
        person = row["patient"]
        if purpose == "care" and person != patient:
            continue
        consent = db.execute("SELECT allowed FROM pilot_permissions WHERE patient=? AND purpose=? AND recipient=?",
                             (person,purpose,STUDY if purpose=="study" else recipient)).fetchone()
        if person not in patients or row["field"] not in fields:
            reason = "Outside approved scope"
        elif not (consent[0] if consent else purpose=="study" and study["basis"]=="waiver"):
            reason = "Permission unavailable"
        elif grade(row) > minimum:
            reason = {"D":"Patient match pending", "X":"Rejected", "C":"Unchecked"}.get(grade(row), "Below study threshold")
        else:
            included.append(row)
            continue
        omitted[reason] += 1
        exclusions.append((row["id"],reason))
    if not included:
        raise PermissionError("No eligible values for this purpose")
    if purpose == "study":
        small = {field for field in fields
                 if len({v["patient"] for v in included if v["field"] == field}) < study["group_size"]}
        for row in included:
            if row["field"] in small:
                omitted["Below minimum group size"] += 1
                exclusions.append((row["id"],"Below minimum group size"))
        included = [v for v in included if v["field"] not in small]
        if not included:
            raise PermissionError("Too few distinct subjects for the selected fields")
    package = uuid.uuid4().hex
    manifest = dict(included=len(included), excluded=dict(omitted))
    db.execute("INSERT INTO pilot_releases VALUES (?,?,?,?,?)",
               (package,recipient,purpose,datetime.now(timezone.utc).isoformat(),json.dumps(manifest)))
    db.executemany("INSERT INTO pilot_links VALUES (?,?)", [(package,r["id"]) for r in included])
    db.executemany("INSERT INTO pilot_omissions VALUES (?,?,?)",
                   [(package,ident,reason) for ident,reason in exclusions])
    return dict(package=package,purpose=purpose,manifest=manifest,values=[project(r,purpose) for r in included])
