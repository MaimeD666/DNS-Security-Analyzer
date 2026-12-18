"""HTTP-адаптер для синхронного контроллера сеанса."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal, Protocol

from fastapi import FastAPI, HTTPException, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from dns_analyzer.contracts import Query


INDEX_HTML = Path(__file__).resolve().parents[1] / "frontend" / "index.html"
Source = Literal["live", "replay"]
Snapshot = dict[str, Any]


class Traffic(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    scenario: Literal["normal", "suspicious", "mixed", "random"] = "normal"
    rate: int = Field(default=1, strict=True, ge=0, le=10)


class Controller(Protocol):
    def start(self, source: Source, traffic: Traffic | None = None, duration: int = 0) -> Snapshot: ...

    def configure(self, traffic: Traffic) -> Snapshot: ...

    def send_one(self) -> Snapshot: ...

    def stop(self) -> Snapshot: ...

    def snapshot(self) -> Snapshot: ...

    def window_queries(self, window_id: int) -> list[Query] | None: ...


class StartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Source
    traffic: Traffic | None = None
    duration: int = Field(default=0, strict=True, ge=0, le=600, multiple_of=10)

    @model_validator(mode="after")
    def live_only(self):
        if self.source == "replay" and (self.traffic is not None or self.duration):
            raise ValueError("Настройки генератора доступны только для LIVE.")
        return self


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
            if body.traffic is None and not body.duration:
                return controller.start(body.source)
            return controller.start(body.source, body.traffic, body.duration)
        except RuntimeError as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(error) or "Сеанс уже запущен.",
            ) from error

    @app.post("/api/traffic")
    def configure(body: Traffic) -> Snapshot:
        try:
            return controller.configure(body)
        except RuntimeError as error:
            raise HTTPException(409, detail=str(error)) from error

    @app.post("/api/send")
    def send_one() -> Snapshot:
        try:
            return controller.send_one()
        except RuntimeError as error:
            raise HTTPException(409, detail=str(error)) from error

    @app.post("/api/stop")
    def stop() -> Snapshot:
        return controller.stop()

    @app.get("/api/windows/{window_id}/queries")
    def window_queries(window_id: int, response: Response) -> list[Query]:
        response.headers["Cache-Control"] = "no-store"
        queries = controller.window_queries(window_id)
        if queries is None:
            raise HTTPException(404, detail="Окно больше недоступно.")
        return queries

    @app.get("/api/state")
    def state(response: Response) -> Snapshot:
        response.headers["Cache-Control"] = "no-store"
        return controller.snapshot()

    return app
