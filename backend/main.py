import logging

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from backend.investigation import router as investigation_router
from backend.schemas import ErrorResponse
from services.errors import InvestigationAlreadyExists, InvestigationNotFound


logger = logging.getLogger(__name__)

app = FastAPI(
    title="LAIN Graph API",
    description="Локальный API для расследования доменов и поиска общих сущностей",
    responses={500: {"model": ErrorResponse, "description": "Внутренняя ошибка сервера"}},
)

app.include_router(investigation_router, prefix="/api")


@app.exception_handler(InvestigationNotFound)
async def not_found_handler(request: Request, exc: InvestigationNotFound):
    return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(exc)})


@app.exception_handler(InvestigationAlreadyExists)
async def conflict_handler(request: Request, exc: InvestigationAlreadyExists):
    return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={"detail": str(exc)})


@app.exception_handler(Exception)
async def unexpected_error_handler(request: Request, exc: Exception):
    logger.error("Ошибка %s %s", request.method, request.url.path, exc_info=exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Внутренняя ошибка сервера"},
    )
