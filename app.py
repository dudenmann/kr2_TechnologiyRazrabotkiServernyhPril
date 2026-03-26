import re
import time
import uuid
from pathlib import Path
from typing import Optional

from fastapi import Cookie, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from itsdangerous import BadSignature, Signer


app = FastAPI(title="KR2 FastAPI Tasks")
BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

SECRET_KEY = "replace-with-env-secret-in-real-project"
SESSION_COOKIE = "session_token"
SESSION_MAX_AGE_SECONDS = 300
SESSION_RENEW_AFTER_SECONDS = 180
signer = Signer(SECRET_KEY)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class UserCreate(BaseModel):
    name: str = Field(min_length=1)
    email: str
    age: Optional[int] = Field(default=None, gt=0)
    is_subscribed: Optional[bool] = False

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        if not EMAIL_RE.match(value):
            raise ValueError("Invalid email format")
        return value


class LoginData(BaseModel):
    username: str
    password: str


sample_products = [
    {"product_id": 123, "name": "Smartphone", "category": "Electronics", "price": 599.99},
    {"product_id": 456, "name": "Phone Case", "category": "Accessories", "price": 19.99},
    {"product_id": 789, "name": "Iphone", "category": "Electronics", "price": 1299.99},
    {"product_id": 101, "name": "Headphones", "category": "Accessories", "price": 99.99},
    {"product_id": 202, "name": "Smartwatch", "category": "Electronics", "price": 299.99},
]
products_by_id = {item["product_id"]: item for item in sample_products}


def build_session_token(user_id: str, timestamp: Optional[int] = None) -> str:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    payload = f"{user_id}.{ts}"
    return signer.sign(payload.encode()).decode()


def parse_session_token(token: str) -> tuple[str, Optional[str], Optional[int]]:
    try:
        unsigned = signer.unsign(token).decode()
    except BadSignature:
        return "invalid", None, None

    parts = unsigned.split(".")
    if len(parts) != 2:
        return "invalid", None, None

    user_id, ts_raw = parts
    try:
        uuid.UUID(user_id)
        timestamp = int(ts_raw)
    except (ValueError, TypeError):
        return "invalid", None, None

    now_ts = int(time.time())
    delta = now_ts - timestamp

    if delta < 0:
        return "invalid", None, None
    if delta > SESSION_MAX_AGE_SECONDS:
        return "expired", user_id, timestamp
    return "ok", user_id, timestamp


def maybe_renew_cookie(response: Response, user_id: str, last_activity: int) -> None:
    delta = int(time.time()) - last_activity
    if SESSION_RENEW_AFTER_SECONDS <= delta < SESSION_MAX_AGE_SECONDS:
        response.set_cookie(
            key=SESSION_COOKIE,
            value=build_session_token(user_id),
            httponly=True,
            secure=False,
            max_age=SESSION_MAX_AGE_SECONDS,
            samesite="lax",
        )


async def read_login_input(request: Request) -> LoginData:
    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
        data = await request.json()
        return LoginData(**data)

    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        form = await request.form()
        return LoginData(username=form.get("username"), password=form.get("password"))

    raise HTTPException(status_code=400, detail="Use JSON or form-data")


@app.post("/users")
def create_user_task_31(user: UserCreate):
    return user.model_dump()


@app.post("/create_user")
def create_user_task_32(user: UserCreate):
    return user.model_dump()


@app.get("/products/search")
def search_products(keyword: str, category: Optional[str] = None, limit: int = 10):
    if limit <= 0:
        raise HTTPException(status_code=400, detail="limit must be > 0")

    keyword_lower = keyword.lower()
    found = []
    for item in sample_products:
        name_hit = keyword_lower in item["name"].lower()
        category_hit = not category or item["category"].lower() == category.lower()
        if name_hit and category_hit:
            found.append(item)
        if len(found) >= limit:
            break
    return found


@app.get("/product/{product_id}")
def get_product(product_id: int):
    product = products_by_id.get(product_id)
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return product


@app.post("/login")
async def login(request: Request, response: Response):
    credentials = await read_login_input(request)
    if credentials.username != "user123" or credentials.password != "password123":
        raise HTTPException(status_code=401, detail="Invalid credentials")

    user_id = str(uuid.uuid4())
    token = build_session_token(user_id=user_id)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        secure=False,
        max_age=SESSION_MAX_AGE_SECONDS,
        samesite="lax",
    )
    return {"message": "Logged in", "user_id": user_id}


@app.get("/user")
def protected_user(session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE)):
    if not session_token:
        raise HTTPException(status_code=401, detail={"message": "Unauthorized"})

    status, user_id, _ = parse_session_token(session_token)
    if status != "ok":
        raise HTTPException(status_code=401, detail={"message": "Unauthorized"})

    return {"user_id": user_id, "username": "user123"}


@app.get("/profile")
def protected_profile(response: Response, session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE)):
    if not session_token:
        raise HTTPException(status_code=401, detail={"message": "Invalid session"})

    status, user_id, last_activity = parse_session_token(session_token)
    if status == "expired":
        raise HTTPException(status_code=401, detail={"message": "Session expired"})
    if status != "ok" or user_id is None or last_activity is None:
        raise HTTPException(status_code=401, detail={"message": "Invalid session"})

    maybe_renew_cookie(response=response, user_id=user_id, last_activity=last_activity)
    return {"user_id": user_id, "username": "user123", "message": "Profile access granted"}


@app.get("/")
def frontend():
    return FileResponse(BASE_DIR / "static" / "index.html")