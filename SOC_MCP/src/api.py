"""
FastAPI HTTP endpoints for health checks and Prometheus metrics.
"""
from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
import time
from sqlalchemy import text

from src.config import settings
from src.utils.logging import get_logger

logger = get_logger(__name__)

# Create FastAPI app
app = FastAPI(
    title="Security SOC MCP Server",
    description="AI-powered Security Operations Center backend",
    version="1.0.0"
)

# Prometheus metrics
REQUEST_COUNT = Counter(
    'soc_mcp_requests_total',
    'Total number of requests',
    ['tool', 'status']
)

REQUEST_DURATION = Histogram(
    'soc_mcp_request_duration_seconds',
    'Request duration in seconds',
    ['tool']
)

ACTIVE_SESSIONS = Gauge(
    'soc_mcp_active_sessions',
    'Number of active sessions'
)

EVENT_COUNT = Gauge(
    'soc_mcp_events_total',
    'Total number of security events in database'
)


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "security_soc_mcp",
        "version": "1.0.0",
        "timestamp": time.time()
    }


@app.get("/ready")
async def readiness_check():
    """Readiness check endpoint."""
    # Check database connectivity
    try:
        from src.database.connection import get_engine
        engine = get_engine()
        
        # Try to get a connection
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        
        return {
            "status": "ready",
            "database": "connected",
            "timestamp": time.time()
        }
    except Exception as e:
        logger.error("Readiness check failed", error=str(e))
        raise HTTPException(status_code=503, detail="Service not ready")


@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint."""
    if not settings.enable_metrics:
        raise HTTPException(status_code=404, detail="Metrics disabled")
    
    return PlainTextResponse(
        generate_latest(),
        media_type=CONTENT_TYPE_LATEST
    )


@app.get("/")
async def root():
    """Root endpoint with service information."""
    return {
        "service": "Security SOC MCP Server",
        "version": "1.0.0",
        "description": "AI-powered Security Operations Center backend",
        "tools": [
            "query_siem_logs",
            "lookup_threat_intel",
            "get_asset_context",
            "search_email_threats",
            "correlate_events",
            "analyze_attack_pattern",
            "create_incident_ticket",
            "execute_containment_action"
        ],
        "endpoints": {
            "health": "/health",
            "ready": "/ready",
            "metrics": "/metrics" if settings.enable_metrics else None
        }
    }


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.metrics_port,
        log_level=settings.log_level.lower()
    )