"""GraphGuard AI API. Start with: uvicorn backend.app.main:app"""
import logging
import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))   # works without installing the package

from fastapi import APIRouter, FastAPI, Request  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from sqlalchemy import text  # noqa: E402

from .api import auth, datasets, detection, registry  # noqa: E402
from .core.config import ROOT, get_settings  # noqa: E402
from .database.session import engine, new_session  # noqa: E402
from .services.inference import sync_registry  # noqa: E402
from .workers import jobs  # noqa: E402

logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("graphguard.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    with new_session() as db:
        log.info("registered %d model artifacts, imported %d experiments", sync_registry(db), registry.import_experiments(db))
        db.commit()
    stop, thread = threading.Event(), None
    if get_settings().embedded_worker:
        jobs.recover()
        thread = threading.Thread(target=jobs.loop, args=(stop,), daemon=True)
        thread.start()
    yield
    stop.set()
    if thread:
        thread.join(10)


app = FastAPI(title="GraphGuard AI", version="1.0.0", lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json",
              description="Defensive analytics over offline network-flow records.")
app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_origins, allow_methods=["*"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def access_log(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    log.info("%s %s %s %.0fms", request.method, request.url.path, response.status_code, (time.perf_counter() - t0) * 1000)
    return response


@app.exception_handler(Exception)
async def unexpected(request: Request, exc: Exception):
    log.exception("unhandled error on %s", request.url.path)
    return JSONResponse({"detail": "The server hit an unexpected error. It has been logged."}, 500)


api = APIRouter(prefix="/api")


@api.get("/health", tags=["system"])
def health() -> dict:
    with engine().connect() as c:
        c.execute(text("select 1"))
    return {"status": "ok", "database": engine().dialect.name}


for r in (auth.router, datasets.router, detection.router, registry.router):
    api.include_router(r)
app.include_router(api)

dist = ROOT / "frontend" / "dist"
if dist.exists():   # production build served by the same process
    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        from fastapi.responses import FileResponse
        if path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, 404)
        f = (dist / path).resolve()
        return FileResponse(f if f.is_file() and dist.resolve() in f.parents else dist / "index.html")
