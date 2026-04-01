import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from api.dashboard.routes import router as dashboard_router
from api.routers import router

_API_DIR = Path(__file__).resolve().parent


@asynccontextmanager
async def lifespan(app: FastAPI):
    from api.dashboard.packet_sniffer import start_background_capture
    from api.dashboard.traffic import prime_network_counters

    start_background_capture()
    await asyncio.sleep(0.05)
    prime_network_counters()
    yield
    from api.dashboard.packet_sniffer import stop_capture

    stop_capture()


app = FastAPI(
    title="IoT Anomaly Detector API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
app.include_router(dashboard_router)
app.mount(
    "/dashboard/assets",
    StaticFiles(directory=_API_DIR / "static" / "dashboard"),
    name="dashboard_assets",
)


@app.get("/")
def root():
    return {
        "message": "Detector API",
        "docs": "/docs",
        "health": "/v1/health",
        "dashboard": "/dashboard",
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api.main:app", host="127.0.0.1", port=8000, reload=False)
