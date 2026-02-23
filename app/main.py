from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import sys
from pathlib import Path

from starlette.responses import JSONResponse

# Fix Python path when run directly
if __name__ == "__main__":
    # Get this file's location: app/main.py
    current_file = Path(__file__).resolve()
    # Project root is parent of 'app' folder
    project_root = current_file.parent.parent
    
    str_root = str(project_root)
    if str_root not in sys.path:
        sys.path.insert(0, str_root)
        print(f"Added to path: {str_root}")

from app.modules.passwords.routes import router as passwords_router
from app.config import settings
from app.supabase_routes import router as supabase_router

limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title=settings.app_name,
    description="""
    Security Hub API: Multi-purpose Cybersecurity hub which does the following:
    1. Password Generation
    2. Password Validation/Analysis (How secure is the password? And is it a good password to use)
    3. Breach Checking (Has this password been found in a breach?) - This is achieved through HaveIBeenPwned's API to check for breached passwords
    4. Policy Validation (Does this password appropriately follow the requirements set out by the NCSC?)
    5. Rate limiting protection

    All endpoints require X-API-Key header except /health and /docs
    """,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Rate limiter state
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS for educational frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(passwords_router)
app.include_router(supabase_router)

@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(
        status_code=429,
        content={"detail" : "Rate limit exceeded", "retry_after" : "60 seconds"}
    )

@app.get("/health")
async def health_check():
    return {"status": "healthy", "version": "0.1.0", "features": ["password_generation", "password_analysis", "breach_checking", "policy_validation", "api_key_auth", "rate_limiting"], "authentication_required": True}

@app.get("/")
async def root():
    return {
        "message": "Security Hub API",
        "docs": "/docs",
        "health": "/health",
        "authentication": "X-API-Key header required for all endpoints"
    }


@app.get("/favicon.ico")
async def favicon():
    return Response(content=b"", media_type="image/x-icon")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)