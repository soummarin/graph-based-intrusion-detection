from typing import Annotated

from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from ..core.security import read_token
from ..database.session import get_db
from ..models.entities import User

oauth = OAuth2PasswordBearer(tokenUrl="/api/auth/login")
Db = Annotated[Session, Depends(get_db)]


def current_user(token: Annotated[str, Depends(oauth)], db: Db) -> User:
    user = db.get(User, read_token(token))
    if not user:
        raise HTTPException(401, "This account no longer exists.")
    return user


def admin(user: Annotated[User, Depends(current_user)]) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Only an administrator can do this.")
    return user


CurrentUser = Annotated[User, Depends(current_user)]
Admin = Annotated[User, Depends(admin)]
