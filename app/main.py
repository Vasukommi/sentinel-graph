from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.database import init_database
from app.routes.health import router as health_router
from app.routes.scans import router as scans_router


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_database()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Sentinel-Graph",
        description="Autonomous Cloud Security & Compliance Agent for AWS",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.include_router(health_router)
    app.include_router(scans_router)

    @app.get("/")
    def api_info():
        return {
            "status": "ok",
            "service": "Welcome to Sentinel-Graph API",
            "docs_url": "/docs",
        }

    return app


app = create_app()
