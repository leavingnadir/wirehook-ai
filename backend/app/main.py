import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.endpoints import analysis, pcap, phishing, threat_intel
from app.core.config import settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_keys()
    yield


app = FastAPI(
    title="WireHook AI",
    description="AI-assisted SOC workbench for PCAP packet inspection and phishing analysis.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(pcap.router)
app.include_router(phishing.router)
app.include_router(analysis.router)
app.include_router(threat_intel.router)


@app.get("/health")
async def health_check():
    return {"status": "ok", "service": "WireHook AI Backend"}