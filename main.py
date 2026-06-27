from typing import Sequence

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import PlainTextResponse

from db import crud
from db.crud import SessionDep
from lib.logging_config import logger
from models.database import Person
from models.request import ModelRequestQuery
from models.response import ModelResponsePersonAggregatedMasking

from lib.masking import mask_list

app = FastAPI(
    root_path="/leak-check",
    title="172.16.1.4",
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
    }
)

# 允许跨域
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Catch-all handler so unhandled errors return structured JSON instead of
    a raw 500 with no body.  The error is always logged with the full traceback."""
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )


@app.get("", summary="Hello leak-check! 🚀 http://172.16.1.4/leak-check",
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
    try:
        counts = crud.read_counts(session=session)
    except Exception as e:
        logger.error("get_counts failed: %s", e)
        raise HTTPException(status_code=503, detail="Database unavailable")
    return counts


@app.post(
    "/dig/masking",
    summary="查询 个人信息“泄漏” 记录 - 脱敏",
    response_model=ModelResponsePersonAggregatedMasking,
)
def get_person_by_dig(body: ModelRequestQuery, session: SessionDep):
    persons: Sequence[Person] = []

    match body.type:
        case "phone":
            persons = crud.read_persons_by_dig(session, phone_=body.q)

        case "qq":
            try:
                qq_val = int(body.q)
            except (ValueError, TypeError) as e:
                logger.warning("Invalid QQ value %r: %s", body.q, e)
                raise HTTPException(
                    status_code=422,
                    detail=f"Invalid QQ number: {body.q}",
                )
            persons = crud.read_persons_by_dig(session, qq_=qq_val)

        case "email":
            persons = crud.read_persons_by_dig(session, email_=body.q)

        case "id":
            persons = crud.read_persons_by_dig(session, id_=body.q.upper())

        case _:
            logger.error("Unexpected query type %r for q=%r", body.type, body.q)
            raise HTTPException(
                status_code=422,
                detail=f"Unsupported query type: {body.type}",
            )

    # ========================
    # 2. 脱敏聚合（核心）
    # ========================
    aggregated = ModelResponsePersonAggregatedMasking(
        id=mask_list("id", (p.id for p in persons)),
        name=mask_list("name", (p.name for p in persons)),
        receiver=mask_list("receiver", (p.receiver for p in persons)),
        nickname=mask_list("nickname", (p.nickname for p in persons)),
        phone=mask_list("phone", (p.phone for p in persons)),
        email=mask_list("email", (p.email for p in persons)),
        qq=mask_list("qq", (p.qq for p in persons)),
        weibo=mask_list("weibo", (p.weibo for p in persons)),
        address=mask_list("address", (p.address for p in persons)),
        car=mask_list("car", (p.car for p in persons)),
        contact=mask_list("contact", (p.contact for p in persons)),
        company=mask_list("company", (p.company for p in persons)),
        source=list({
            p.source_obj.source
            for p in persons
            if p.source_obj and p.source_obj.source
        }),
    )

    return aggregated
