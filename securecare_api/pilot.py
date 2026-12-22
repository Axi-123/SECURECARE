"""Synthetic report review and purpose-bound package endpoints."""
from datetime import date
import json
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field

from securecare_core import provenance as core
from .schemas import Input
from .security import principal, write_guard

router = APIRouter(prefix="/pilot", tags=["Synthetic lab pilot"], dependencies=[Depends(write_guard)])
LabField = Literal["Haemoglobin","Glucose"]


class Entry(Input):
    field: LabField
    value: float = Field(ge=0, le=10000, allow_inf_nan=False)


class Review(Input):
    action: Literal["confirm","check","reject","correct"]
    value: float | None = Field(default=None, ge=0, le=10000, allow_inf_nan=False)


class Approval(Input):
    researcher: str
    ethics: bool
    hospital: bool
    basis: Literal["consent","waiver","pending"]
    expiry: str
    minimum: Literal["A","B"]
    group_size: int = Field(ge=2, le=100)
    fields: list[LabField] = Field(min_length=1,max_length=2)
    patients: list[str] = Field(min_length=1,max_length=3)


class Permission(Input):
    purpose: Literal["study","care"]
    recipient: str
    allowed: bool


class Request(Input):
    purpose: Literal["study","care"]
    patient: str | None = None


def require(user, role):
    if user["role"] != role:
        raise HTTPException(403,"Role unavailable for this action")


def directory(db,role):
    return [dict(r) for r in db.execute("SELECT username,full_name FROM users WHERE role=? AND is_active=1",(role,))]


@router.get("")
def dashboard(user=Depends(principal)):
    with core.transaction(user,"PILOT_VIEW") as (db,log):
        role, name = user["role"],user["username"]
        result = {"notices":[dict(r) for r in db.execute("""
            SELECT DISTINCT n.package,n.reason,n.created FROM pilot_notices n
            JOIN pilot_releases r USING(package) WHERE r.recipient=? ORDER BY n.created DESC""",(name,))]}
        if role=="Administrator":
            result["researchers"]=directory(db,"Researcher")
            result["patients"]=core.PATIENTS
            study=db.execute("SELECT * FROM pilot_study WHERE id=?",(core.STUDY,)).fetchone()
            result["study"]=dict(study) if study else None
            if study:
                for key in ("fields","patients"):
                    result["study"][key]=json.loads(study[key])
            result["queue"]=[]
            for r in core.current(db):
                if core.grade(r)=="X":
                    continue
                waiting = study and r["field"] in result["study"]["fields"] and r["patient"] in result["study"]["patients"]
                priority = 1 if r["issue"]=="Visit pending" else 2 if waiting else 3 if r["issue"] else 4
                result["queue"].append(dict(id=r["id"],patient=r["patient"],report=r["report"],
                    field=r["field"],value=core.number(r),unit=core.FIELDS[r["field"]],source=r["source"],
                    matched=r["matched"],grade=core.grade(r),issue=r["issue"],priority=priority))
            result["queue"].sort(key=lambda r:(r["grade"] in ("A","B"),r["priority"],r["id"]))
        if role=="Patient":
            result["providers"]=directory(db,"Provider")
            result["permissions"]=[dict(r) for r in db.execute("SELECT * FROM pilot_permissions WHERE patient=?",(name,))]
        if role=="Provider":
            result["patients"]=[r[0] for r in db.execute("""SELECT patient FROM pilot_permissions
                WHERE purpose='care' AND allowed=1 AND recipient=?""",(name,))]
        return result


@router.post("/entry")
def submit(body:Entry,user=Depends(principal)):
    require(user,"Patient")
    with core.transaction(user,"PILOT_UPLOAD") as (db,log):
        if user["username"] not in core.PATIENTS:
            raise HTTPException(403,"Only synthetic pilot participants can submit results")
        log["report"]=uuid.uuid4().hex
        core.add(db,user["username"],"patient","suggested","unchecked",body.field,body.value,"Manual entry",log["report"])
    return {"status":"Queued for patient matching"}


@router.post("/review/{ident}")
def review(ident:int,body:Review,user=Depends(principal)):
    require(user,"Administrator")
    try:
        with core.transaction(user,"PILOT_"+body.action.upper()) as (db,log):
            log["value_id"]=ident
            core.review(db,ident,body.action,body.value)
    except ValueError as exc:
        raise HTTPException(409,str(exc)) from exc
    return {"status":"Review saved"}


@router.post("/permission")
def permission(body:Permission,user=Depends(principal)):
    require(user,"Patient")
    with core.transaction(user,"PILOT_PERMISSION") as (db,log):
        choices=[core.STUDY] if body.purpose=="study" else [p["username"] for p in directory(db,"Provider")]
        if body.recipient not in choices:
            raise HTTPException(422,"Invalid recipient")
        log.update(body.model_dump())
        core.permission(db,user["username"],body.purpose,body.recipient,body.allowed)
    return {"status":"Permission saved"}


@router.post("/study")
def approve(body:Approval,user=Depends(principal)):
    require(user,"Administrator")
    try:
        expiry=date.fromisoformat(body.expiry)
    except ValueError as exc:
        raise HTTPException(422,"Invalid end date") from exc
    with core.transaction(user,"PILOT_APPROVAL") as (db,log):
        if not set(body.patients)<=set(core.PATIENTS) or body.researcher not in [r["username"] for r in directory(db,"Researcher")]:
            raise HTTPException(422,"Invalid study scope")
        log.update(body.model_dump())
        db.execute("INSERT OR REPLACE INTO pilot_study VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (core.STUDY,body.researcher,body.ethics,body.hospital,body.basis,expiry.isoformat(),
                    body.minimum,body.group_size,json.dumps(body.fields),json.dumps(body.patients)))
    return {"status":"Study decision recorded"}


@router.post("/package")
def package(body:Request,user=Depends(principal)):
    require(user,"Provider" if body.purpose=="care" else "Researcher")
    try:
        with core.transaction(user,"PILOT_RELEASE") as (db,log):
            result=core.release(db,user,body.purpose,body.patient)
            log.update(package=result["package"],purpose=body.purpose,**result["manifest"])
            return result
    except PermissionError as exc:
        raise HTTPException(403,str(exc)) from exc
