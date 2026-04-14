from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from typing import List

from models import (
    UserCreate,
    UserPublic,
    Token,
    TokenRefreshRequest,
    ChangePasswordRequest,
    DeleteAccountRequest,
    UserInDB,
)
from database import fake_users_db, token_blacklist
from security import (
    get_password_hash,
    authenticate_user,
    create_access_token,
    create_refresh_token,
    get_current_user,
    require_role,
    verify_token,
)

app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


@app.post("/register", status_code=201, response_model=UserPublic)
def register(user: UserCreate):
    if user.username in fake_users_db:
        raise HTTPException(status_code=400, detail="Username exists")
    hashed = get_password_hash(user.password)
    new_user = UserInDB(
        username=user.username,
        email=user.email,
        hashed_password=hashed,
        role="user",
        is_active=True,
    )
    fake_users_db[user.username] = new_user
    return UserPublic(username=new_user.username, email=new_user.email, role=new_user.role)


@app.post("/login", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends()):
    user = authenticate_user(form.username, form.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    access = create_access_token(user.username)
    refresh = create_refresh_token(user.username)
    return Token(access_token=access, refresh_token=refresh)


@app.post("/refresh", response_model=Token)
def refresh_token(body: TokenRefreshRequest):
    username = verify_token(body.refresh_token, "refresh")
    access = create_access_token(username)
    refresh = create_refresh_token(username)
    return Token(access_token=access, refresh_token=refresh)


@app.post("/logout")
def logout(
    user: UserInDB = Depends(get_current_user),
    token: str = Depends(oauth2_scheme),
):
    token_blacklist.add(token)
    return {"message": "Logged out"}


@app.get("/profile", response_model=UserPublic)
def profile(user: UserInDB = Depends(get_current_user)):
    return UserPublic(username=user.username, email=user.email, role=user.role)


@app.put("/change-password")
def change_password(body: ChangePasswordRequest, user: UserInDB = Depends(get_current_user)):
    if not authenticate_user(user.username, body.old_password):
        raise HTTPException(status_code=401, detail="Wrong old password")
    user.hashed_password = get_password_hash(body.new_password)
    fake_users_db[user.username] = user
    return {"message": "Password changed"}


@app.delete("/profile")
def delete_profile(body: DeleteAccountRequest, user: UserInDB = Depends(get_current_user)):
    if not authenticate_user(user.username, body.password):
        raise HTTPException(status_code=401, detail="Wrong password")
    del fake_users_db[user.username]
    return {"message": "Account deleted"}


@app.get("/admin/users", response_model=List[UserPublic])
def admin_users(admin: UserInDB = Depends(require_role("admin"))):
    return [
        UserPublic(username=u.username, email=u.email, role=u.role)
        for u in fake_users_db.values()
    ]


@app.get("/")
def root():
    return {"message": "API works"}
