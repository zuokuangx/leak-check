from typing import Sequence

from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import PlainTextResponse

from db import crud
from db.crud import SessionDep
from lib.aggregation import build_masked_aggregation
from models.database import Person
from models.request import ModelRequestQuery
from models.response import ModelResponsePersonAggregatedMasking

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
    return f"Hello leak-check!\n"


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
)
def get_person_by_dig(body: ModelRequestQuery, session: SessionDep):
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


    aggregated = ModelResponsePersonAggregatedMasking(**build_masked_aggregation(persons))

    return aggregated
