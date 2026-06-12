from secrets import compare_digest
from typing import Annotated, Callable

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from pii_proxy.application.infer import (
    Actor,
    AuditUnavailable,
    InferenceUnavailable,
    InferWithMasking,
    RestorationDenied,
)


class InferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=20_000)
    restore: bool = False


class InferResponse(BaseModel):
    request_id: str
    text: str


bearer = HTTPBearer()


def authenticate_with(reader_token: str, restorer_token: str) -> Callable:
    reader = reader_token.encode()
    restorer = restorer_token.encode()

    def authenticate(
        credential: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
    ) -> Actor:
        presented = credential.credentials.encode()
        if compare_digest(presented, restorer):
            return Actor("restorer", can_restore=True)
        if compare_digest(presented, reader):
            return Actor("reader", can_restore=False)
        raise HTTPException(401, "Invalid bearer credential", headers={"WWW-Authenticate": "Bearer"})

    return authenticate


def create_app(use_case: InferWithMasking, reader_token: str, restorer_token: str) -> FastAPI:
    app = FastAPI(title="PII inference proxy")
    authenticate = authenticate_with(reader_token, restorer_token)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_, __):
        return JSONResponse(
            status_code=422,
            content={"detail": "Provide text between 1 and 20000 characters and a restore flag."},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/v1/infer", response_model=InferResponse)
    def infer(body: InferRequest, response: Response, actor: Annotated[Actor, Depends(authenticate)]):
        response.headers["Cache-Control"] = "no-store"
        try:
            result = use_case.run(actor, body.text, body.restore)
        except RestorationDenied as exc:
            raise HTTPException(403, "Restoration is not permitted") from exc
        except InferenceUnavailable as exc:
            raise HTTPException(502, "Inference is unavailable") from exc
        except AuditUnavailable as exc:
            raise HTTPException(503, "Audit storage is unavailable") from exc
        return InferResponse(request_id=result.request_id, text=result.text)

    return app
