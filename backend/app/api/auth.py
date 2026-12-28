from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func, select

from ..core.config import get_settings
from ..core.security import create_token, hash_password, limiter, verify_password
from ..models.entities import User
from ..repositories.repo import audit
from ..schemas.api import Credentials, NewUser, PasswordChange, Token, UserOut
from .deps import Admin, CurrentUser, Db

router = APIRouter(prefix="/auth", tags=["auth"])
_DUMMY = hash_password("timing-equaliser")


@router.get("/setup")
def setup_needed(db: Db) -> dict:
    return {"needs_setup": db.scalar(select(func.count(User.id))) == 0}


@router.post("/setup", response_model=Token, status_code=201)
def first_account(body: Credentials, db: Db, request: Request):
    """Create the first administrator. Closed as soon as any account exists."""
    limiter.check(f"setup:{request.client.host}", 10)
    if db.scalar(select(func.count(User.id))):
        raise HTTPException(409, "Setup is already complete. Ask an administrator for an account.")
    user = User(email=body.email.lower(), password_hash=hash_password(body.password), role="admin")
    db.add(user)
    db.flush()
    audit(db, user.id, "setup")
    db.commit()
    return Token(access_token=create_token(user.id))


@router.post("/login", response_model=Token)
def login(form: Annotated[OAuth2PasswordRequestForm, Depends()], db: Db, request: Request):
    limiter.check(f"login:{request.client.host}", get_settings().login_attempts_per_minute)
    user = db.scalar(select(User).where(User.email == form.username.lower()))
    ok = verify_password(form.password, user.password_hash if user else _DUMMY)   # same cost for unknown emails
    if not (user and ok):
        audit(db, None, "login_failed", form.username[:120])
        db.commit()
        raise HTTPException(401, "Email or password is incorrect.")
    audit(db, user.id, "login")
    db.commit()
    return Token(access_token=create_token(user.id))


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser):
    return user


@router.post("/password", status_code=204)
def change_password(body: PasswordChange, user: CurrentUser, db: Db):
    limiter.check(f"password:{user.id}", 10)
    if not verify_password(body.current, user.password_hash):
        raise HTTPException(403, "The current password is incorrect.")
    user.password_hash = hash_password(body.new)
    audit(db, user.id, "password_changed")
    db.commit()


@router.get("/users", response_model=list[UserOut])
def users(_: Admin, db: Db):
    return db.scalars(select(User).order_by(User.id)).all()


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: NewUser, actor: Admin, db: Db):
    if db.scalar(select(User).where(User.email == body.email.lower())):
        raise HTTPException(409, "An account with this email already exists.")
    user = User(email=body.email.lower(), password_hash=hash_password(body.password), role=body.role)
    db.add(user)
    audit(db, actor.id, "user_created", body.email, role=body.role)
    db.commit()
    return user
