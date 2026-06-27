import os
import time
from collections import defaultdict
from typing import Sequence

from fastapi import FastAPI, Request, Security, HTTPException
from fastapi.security import APIKeyHeader
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import PlainTextResponse

from db import crud
from db.crud import SessionDep
from models.database import Person
from models.request import ModelRequestQuery
from models.response import ModelResponsePersonAggregatedMasking

from lib.masking import mask_list


# =========================
# 环境变量配置
# =========================
API_KEY = os.environ.get("LEAK_CHECK_API_KEY", "")
ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "").split(",")
ALLOWED_ORIGINS = [o.strip() for o in ALLOWED_ORIGINS if o.strip()]
DISABLE_DOCS = os.environ.get("DISABLE_DOCS", "true").lower() == "true"
RATE_LIMIT_RPM = int(os.environ.get("RATE_LIMIT_RPM", "30"))

app = FastAPI(
    root_path="/leak-check",
    title="leak-check",
    version="3.0.0",
    summary="个人信息 “泄漏” 查询接口",
    contact={
        "name": "嘉林数据",
        "url": "https://leak-check.garinasset.com",
        "email": "contact@garinasset.com",
    },
    license_info={
        "name": "CC BY 4.0",
        "identifier": "CC-BY-4.0",
    },
    docs_url=None if DISABLE_DOCS else "/docs",
    redoc_url=None if DISABLE_DOCS else "/redoc",
    openapi_url=None if DISABLE_DOCS else "/openapi.json",
)

# 跨域：仅允许配置的来源
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS if ALLOWED_ORIGINS else ["https://leak-check.garinasset.com"],
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)


# =========================
# API Key 认证
# =========================
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def verify_api_key(api_key: str = Security(api_key_header)):
    if not API_KEY:
        return None
    if not api_key or api_key != API_KEY:
        raise HTTPException(status_code=403, detail="无效的 API Key")
    return api_key


# =========================
# 速率限制
# =========================
_rate_limit_store: dict[str, list[float]] = defaultdict(list)


async def check_rate_limit(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    window_start = now - 60
    timestamps = _rate_limit_store[client_ip]
    _rate_limit_store[client_ip] = [t for t in timestamps if t > window_start]
    if len(_rate_limit_store[client_ip]) >= RATE_LIMIT_RPM:
        raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")
    _rate_limit_store[client_ip].append(now)


@app.get("", summary="Hello leak-check! 🚀",
         response_class=PlainTextResponse,
         responses={
             200: {
                 "content": {
                     "text/plain": {
                         "example": "Hello leak-check!\n"
                     }
                 }
             }
         }
         )
async def root():
    return "Hello leak-check!\n"


@app.get("/", summary="响应 数据库 记录",
         response_class=PlainTextResponse,
         responses={
             200: {
                 "content": {
                     "text/plain": {
                         "example": "0\n"
                     }
                 }
             }
         }
         )
async def get_counts(session: SessionDep):
    counts = crud.read_counts(session=session)
    return counts


@app.post(
    "/dig/masking",
    summary="查询 个人信息“泄漏” 记录 - 脱敏",
    response_model=ModelResponsePersonAggregatedMasking,
    dependencies=[Security(verify_api_key)],
)
async def get_person_by_dig(body: ModelRequestQuery, session: SessionDep, request: Request):
    await check_rate_limit(request)

    persons: Sequence[Person] = []

    match body.type:
        case "phone":
            persons = crud.read_persons_by_dig(session, phone_=body.q)

        case "qq":
            persons = crud.read_persons_by_dig(session, qq_=int(body.q))

        case "email":
            persons = crud.read_persons_by_dig(session, email_=body.q)

        case "id":
            persons = crud.read_persons_by_dig(session, id_=body.q.upper())


    # ========================
    # 2. 脱敏聚合（核心）
    # ========================
    aggregated = ModelResponsePersonAggregatedMasking(
        # 身份证（必须脱敏）
        id=mask_list("id", (p.id for p in persons)),

        # ===== 基础信息 =====
        name=mask_list("name", (p.name for p in persons)),
        receiver=mask_list("receiver", (p.receiver for p in persons)),
        nickname=mask_list("nickname", (p.nickname for p in persons)),

        # ===== 联系方式 =====
        phone=mask_list("phone", (p.phone for p in persons)),
        email=mask_list("email", (p.email for p in persons)),

        # ===== 数字账号 =====
        qq=mask_list("qq", (p.qq for p in persons)),
        weibo=mask_list("weibo", (p.weibo for p in persons)),

        # ===== 其他信息 =====
        address=mask_list("address", (p.address for p in persons)),
        car=mask_list("car", (p.car for p in persons)),
        contact=mask_list("contact", (p.contact for p in persons)),
        company=mask_list("company", (p.company for p in persons)),

        # ===== 来源（不脱敏）=====
        source=list({
            p.source_obj.source
            for p in persons
            if p.source_obj and p.source_obj.source
        })
    )

    return aggregated
