"""HTTP-адаптер для синхронного контроллера сеанса."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal, Protocol

from fastapi import FastAPI, HTTPException, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from pydantic import BaseModel


INDEX_HTML = Path(__file__).resolve().parents[1] / "frontend" / "index.html"
Source = Literal["live", "replay"]
Snapshot = dict[str, Any]


class Controller(Protocol):
    def start(self, source: Source, /) -> Snapshot: ...

    def stop(self) -> Snapshot: ...

    def snapshot(self) -> Snapshot: ...


class StartRequest(BaseModel):
    source: Source


def create_app(controller: Controller) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await run_in_threadpool(controller.stop)

    app = FastAPI(title="DNS Security Analyzer", lifespan=lifespan)

    @app.get("/", response_class=FileResponse, include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(INDEX_HTML, media_type="text/html")

    @app.post("/api/start")
    def start(body: StartRequest) -> Snapshot:
        try:
            return controller.start(body.source)
        except RuntimeError as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(error) or "Сеанс уже запущен.",
            ) from error

    @app.post("/api/stop")
    def stop() -> Snapshot:
        return controller.stop()

    @app.get("/api/state")
    def state(response: Response) -> Snapshot:
        response.headers["Cache-Control"] = "no-store"
        return controller.snapshot()

    return app
