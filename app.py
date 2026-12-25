import json
import uuid
import os
import logging
import threading
import tempfile
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Any, Optional, Union

import dotenv
from jose import jwt, JWTError
from pydantic import BaseModel

from fastapi import (
    FastAPI,
    APIRouter,
    Request,
    UploadFile,
    File,
    Form,
    HTTPException,
    status,
    Cookie,
    Header,
    Depends,
)
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

# --------------------
# config & init
# --------------------

dotenv.load_dotenv()


def parse_bool_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def parse_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
        return value if value > 0 else default
    except ValueError:
        return default


DISABLE_WEB_UI = parse_bool_env("DISABLE_WEB_UI", False)
ENABLE_STATIC_IMAGES = parse_bool_env("ENABLE_STATIC_IMAGES", True)
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
MAX_UPLOAD_MB = parse_int_env("MAX_UPLOAD_MB", 15)
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".webp"}
UPLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MiB

# Logging
os.makedirs("logs", exist_ok=True)

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

if not logger.handlers:
    handler = TimedRotatingFileHandler(
        "logs/info.log",
        when="midnight",
        interval=1,
        backupCount=7,
        encoding="utf-8",
    )
    handler.suffix = "%Y-%m-%d"
    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)

# FastAPI
app = FastAPI(
    docs_url=None if DISABLE_WEB_UI else "/docs",
    redoc_url=None if DISABLE_WEB_UI else "/redoc",
    openapi_url=None if DISABLE_WEB_UI else "/openapi.json",
)

# Paths
IMAGES_DIR = Path("images")
META_PATH = Path("metadata.json")
USER_PATH = Path("user.json")

IMAGES_DIR.mkdir(exist_ok=True)

if ENABLE_STATIC_IMAGES:
    app.mount("/images", StaticFiles(directory=str(IMAGES_DIR)), name="images")

templates: Optional[Jinja2Templates] = None
if not DISABLE_WEB_UI:
    app.mount("/static", StaticFiles(directory="static"), name="static")
    templates = Jinja2Templates(directory="templates")

# --------------------
# storage & cache
# --------------------

METADATA_LOCK = threading.Lock()
IMAGES_CACHE: list[dict[str, Any]] = []
IMAGES_MTIME: float = 0.0


def _load_images_unlocked() -> list[dict[str, Any]]:
    global IMAGES_CACHE, IMAGES_MTIME

    try:
        mtime = META_PATH.stat().st_mtime
    except FileNotFoundError:
        IMAGES_CACHE = []
        IMAGES_MTIME = 0.0
        return IMAGES_CACHE

    if IMAGES_MTIME != mtime:
        with META_PATH.open("r", encoding="utf-8") as f:
            IMAGES_CACHE = json.load(f)
        IMAGES_MTIME = mtime

    return IMAGES_CACHE


def _save_images_unlocked(data: list[dict[str, Any]]) -> None:
    global IMAGES_CACHE, IMAGES_MTIME

    META_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=META_PATH.parent,
        prefix=".metadata.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, META_PATH)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

    IMAGES_CACHE = data
    try:
        IMAGES_MTIME = META_PATH.stat().st_mtime
    except FileNotFoundError:
        IMAGES_MTIME = 0.0


def load_images() -> list[dict[str, Any]]:
    with METADATA_LOCK:
        return list(_load_images_unlocked())


def save_images(data: list[dict[str, Any]]) -> None:
    with METADATA_LOCK:
        _save_images_unlocked(data)


USERS_CACHE: dict[str, dict[str, Any]] = {}
USERS_MTIME: float = 0.0


def load_users_cached() -> dict[str, dict[str, Any]]:
    global USERS_CACHE, USERS_MTIME

    try:
        mtime = USER_PATH.stat().st_mtime
    except FileNotFoundError:
        return {}

    if USERS_MTIME != mtime:
        with USER_PATH.open("r", encoding="utf-8") as f:
            USERS_CACHE = json.load(f)
        USERS_MTIME = mtime

    return USERS_CACHE


def load_users() -> dict[str, dict[str, Any]]:
    return load_users_cached()


# --------------------
# auth & helpers
# --------------------

def get_jwt_secret() -> str:
    secret = os.environ.get("JWT_SECRET")
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWT_SECRET is not configured",
        )
    return secret


def decode_jwt_subject(token: str) -> str:
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=["HS256"])
        sub = payload.get("sub")
        if not sub or not isinstance(sub, str):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid JWT token",
            )
        return sub
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid JWT token",
        )


def verify_permission(required_role: str):
    async def _verify(
        authorization: Optional[str] = Header(default=None),
        access_token: Optional[str] = Cookie(default=None),
    ) -> dict[str, Any]:
        users = load_users()
        user_token: Optional[str] = None

        if authorization is not None:
            parts = authorization.strip().split(None, 1)
            if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid Authorization header",
                )
            bearer_token = parts[1].strip()
            if bearer_token in users:
                user_token = bearer_token
            else:
                user_token = decode_jwt_subject(bearer_token)
        elif access_token:
            user_token = decode_jwt_subject(access_token)
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing authentication token",
            )

        user = users.get(user_token)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not a registered token",
            )

        permissions = list(user.get("permission", []))
        if required_role not in permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Permission denied",
            )

        return {
            "token": user_token,
            "name": user.get("name", "Unknown User"),
            "permission": permissions,
        }

    return _verify


def normalize(s: str) -> str:
    return s.replace(" ", "").lower()


def parse_meta(meta: Union[str, list[str], None]) -> list[str]:
    if meta is None:
        return []
    if isinstance(meta, list):
        return [str(m).strip() for m in meta if str(m).strip()]
    return [m.strip() for m in meta.split(",") if m.strip()]


def search_images(q: str = "") -> list[dict[str, Any]]:
    images = load_images()
    query = normalize(q)

    if not query:
        return images

    return [
        m for m in images
        if query in normalize(m.get("title", ""))
        or any(query in normalize(meta) for meta in m.get("meta", []))
    ]


def build_image_url(request: Request, image_name: str) -> str:
    base = PUBLIC_BASE_URL or str(request.base_url).rstrip("/")
    return f"{base}/images/{image_name}"


def serialize_image(request: Request, item: dict[str, Any]) -> dict[str, Any]:
    return {
        **item,
        "url": build_image_url(request, item["image"]),
    }


def validate_image_name(image_name: str) -> str:
    if (
        not image_name
        or image_name in {".", ".."}
        or Path(image_name).name != image_name
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid image name",
        )
    return image_name


def resolve_image_path(image_name: str) -> Path:
    safe_name = validate_image_name(image_name)
    images_root = IMAGES_DIR.resolve()
    candidate = (images_root / safe_name).resolve()
    if not candidate.is_relative_to(images_root):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid image path",
        )
    return candidate


def check_image_permission(
    item: dict[str, Any],
    current_user: dict[str, Any],
    action: str,
) -> None:
    if "admin" in current_user.get("permission", []):
        return

    uploaded_by = item.get("uploaded_by")
    if not uploaded_by or uploaded_by != current_user["name"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"You can only {action} your own images.",
        )


async def read_validated_upload(image: UploadFile) -> tuple[str, bytes]:
    original_name = Path(image.filename or "").name
    ext = Path(original_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension. Allowed: {allowed}",
        )

    chunks: list[bytes] = []
    total_size = 0
    while True:
        chunk = await image.read(UPLOAD_CHUNK_SIZE)
        if not chunk:
            break
        total_size += len(chunk)
        if total_size > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File too large. Max allowed size is {MAX_UPLOAD_MB} MB.",
            )
        chunks.append(chunk)

    if total_size == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty",
        )

    return ext, b"".join(chunks)


async def create_image_record(
    image: UploadFile,
    title: Optional[str],
    meta: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    ext, content = await read_validated_upload(image)
    filename = f"{uuid.uuid4().hex}{ext}"
    image_path = resolve_image_path(filename)

    resolved_title = (title or "").strip()
    if not resolved_title:
        resolved_title = Path(image.filename or filename).name

    image_path.write_bytes(content)

    new_item: dict[str, Any] = {
        "image": filename,
        "title": resolved_title,
        "meta": parse_meta(meta),
        "uploaded_by": current_user["name"],
    }

    try:
        with METADATA_LOCK:
            images = list(_load_images_unlocked())
            images.append(new_item)
            _save_images_unlocked(images)
    except Exception:
        if image_path.exists():
            image_path.unlink()
        raise

    logger.info(f"Upload image ({filename}, {current_user['name']})")
    return new_item


def update_image_record(
    image_name: str,
    current_user: dict[str, Any],
    title: Optional[str] = None,
    meta: Union[str, list[str], None] = None,
) -> dict[str, Any]:
    safe_name = validate_image_name(image_name)

    with METADATA_LOCK:
        images = list(_load_images_unlocked())
        item = next((i for i in images if i["image"] == safe_name), None)

        if not item:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Image not found",
            )

        check_image_permission(item, current_user, "edit")

        if title is not None:
            item["title"] = title
        if meta is not None:
            item["meta"] = parse_meta(meta)

        updated_item = dict(item)
        _save_images_unlocked(images)

    logger.info(f"Edit image ({safe_name}, {current_user['name']})")
    return updated_item


def delete_image_record(image_name: str, current_user: dict[str, Any]) -> str:
    safe_name = validate_image_name(image_name)
    image_path = resolve_image_path(safe_name)

    with METADATA_LOCK:
        images = list(_load_images_unlocked())
        item = next((i for i in images if i["image"] == safe_name), None)

        if not item:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Image not found",
            )

        check_image_permission(item, current_user, "delete")

        remaining = [i for i in images if i["image"] != safe_name]
        _save_images_unlocked(remaining)

    if image_path.exists() and image_path.is_file():
        image_path.unlink()

    logger.info(f"Delete image ({safe_name}, {current_user['name']})")
    return safe_name


# --------------------
# API schemas & routes
# --------------------

class ImageUpdatePayload(BaseModel):
    title: Optional[str] = None
    meta: Union[list[str], str, None] = None


api_router = APIRouter(prefix="/api")


@api_router.get("/images")
def api_list_images(request: Request, q: str = ""):
    images = search_images(q)
    return {
        "count": len(images),
        "images": [serialize_image(request, item) for item in images],
    }


@api_router.post("/images", status_code=status.HTTP_201_CREATED)
async def api_upload_image(
    request: Request,
    image: UploadFile = File(...),
    title: Optional[str] = Form(default=None),
    meta: str = Form(default=""),
    current_user: dict[str, Any] = Depends(verify_permission("upload")),
):
    item = await create_image_record(image, title, meta, current_user)
    return serialize_image(request, item)


@api_router.patch("/images/{image_name}")
def api_edit_image(
    request: Request,
    image_name: str,
    payload: ImageUpdatePayload,
    current_user: dict[str, Any] = Depends(verify_permission("edit")),
):
    updated = update_image_record(
        image_name=image_name,
        current_user=current_user,
        title=payload.title,
        meta=payload.meta,
    )
    return serialize_image(request, updated)


@api_router.delete("/images/{image_name}")
def api_delete_image(
    image_name: str,
    current_user: dict[str, Any] = Depends(verify_permission("delete")),
):
    deleted = delete_image_record(image_name, current_user)
    return {"deleted": deleted}


app.include_router(api_router)


# --------------------
# web UI routes (optional)
# --------------------

web_router = APIRouter()


@web_router.get("/", response_class=HTMLResponse)
def index(request: Request, q: str = ""):
    images = search_images(q)
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "images": images,
            "query": q,
        },
    )


@web_router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@web_router.post("/getjwt")
def get_jwt(
    request: Request,
    token: str = Form(...),
    users: dict = Depends(load_users),
):
    user_info = users.get(token)

    if not user_info:
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "error": "Invalid Key!",
            },
        )

    expire = datetime.now(timezone.utc) + timedelta(days=365)
    to_encode = {"sub": token, "exp": expire}
    encoded_jwt = jwt.encode(to_encode, get_jwt_secret(), algorithm="HS256")

    redirect = RedirectResponse(url="/", status_code=303)
    redirect.set_cookie(
        key="access_token",
        value=encoded_jwt,
        httponly=True,
        max_age=31536000,
        samesite="lax",
    )

    logger.info(f"User {user_info.get('name')} logged in with token.")
    return redirect


@web_router.get("/upload", response_class=HTMLResponse)
def upload_page(
    request: Request,
    current_user: dict[str, Any] = Depends(verify_permission("upload")),
):
    return templates.TemplateResponse(
        "upload.html",
        {
            "request": request,
        },
    )


@web_router.post("/upload")
async def upload_image(
    image: UploadFile = File(...),
    title: str = Form(...),
    meta: str = Form(""),
    current_user: dict[str, Any] = Depends(verify_permission("upload")),
):
    await create_image_record(image, title, meta, current_user)
    return RedirectResponse("/", status_code=303)


@web_router.get("/edit/{image_name}", response_class=HTMLResponse)
def edit_page(
    request: Request,
    image_name: str,
    current_user: dict[str, Any] = Depends(verify_permission("edit")),
):
    safe_name = validate_image_name(image_name)
    images = load_images()
    item = next((i for i in images if i["image"] == safe_name), None)

    if not item:
        return RedirectResponse("/", status_code=303)

    check_image_permission(item, current_user, "edit")

    return templates.TemplateResponse(
        "edit.html",
        {
            "request": request,
            "item": item,
        },
    )


@web_router.post("/edit/{image_name}")
def edit_image(
    image_name: str,
    title: str = Form(...),
    meta: str = Form(""),
    current_user: dict[str, Any] = Depends(verify_permission("edit")),
):
    update_image_record(
        image_name=image_name,
        current_user=current_user,
        title=title,
        meta=meta,
    )
    return RedirectResponse("/", status_code=303)


@web_router.post("/delete/{image_name}")
def delete_image(
    image_name: str,
    current_user: dict[str, Any] = Depends(verify_permission("delete")),
):
    delete_image_record(image_name, current_user)
    return RedirectResponse("/", status_code=303)


if not DISABLE_WEB_UI:
    app.include_router(web_router)
