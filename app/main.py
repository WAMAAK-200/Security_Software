from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
import sys
from pathlib import Path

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
from app.modules.environments.routes import router as environments_router

app = FastAPI(
    title=settings.app_name,
    description="""
    Security Hub API: Multi-purpose Cybersecurity hub which does the following:
    1. Generate cryptographically secure passwords
    2. Models vulnerabilities based on overall credential security
    3. Teaches credential security and basic cybersecurity practices
    4. Creates environments to model the potential consequences of poor security and how easily it can be exploited

    """,
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS for educational frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(passwords_router)
app.include_router(environments_router)

@app.get("/health")
async def health_check():
    return {"status": "healthy", "version": "0.1.0"}

@app.get("/")
async def root():
    return {
        "message": "Security Gymnasium API",
        "docs": "/docs",
        "health": "/health"
    }


@app.get("/favicon.ico")
async def favicon():
    return FileResponse("static/favicon.ico")  # Or just 404

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)