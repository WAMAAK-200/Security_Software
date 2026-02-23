from sqlalchemy import create_engine, Column, String, DateTime, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import OperationalError
from datetime import datetime
import os
import time


USER = os.getenv("DB_USER")
PASSWORD = os.getenv("DB_PASSWORD")
HOST = os.getenv("DB_HOST")
PORT = os.getenv("DB_PORT") or "5432"
DBNAME = os.getenv("DB_NAME")

DATABASE_URL = os.getenv("DATABASE_URL")

# Prefer an explicit DATABASE_URL if it's well-formed, otherwise fall back to pieces.
if not DATABASE_URL:
    if not all([USER, PASSWORD, HOST, DBNAME]):
        raise RuntimeError(
            "Database configuration is incomplete. "
            "Set DATABASE_URL or DB_USER, DB_PASSWORD, DB_HOST, DB_PORT, DB_NAME."
        )
    DATABASE_URL = f"postgresql+psycopg2://{USER}:{PASSWORD}@{HOST}:{PORT}/{DBNAME}"

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_recycle=300)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class APIKey(Base):
    __tablename__ = "api_keys"

    key_id = Column(String(32), primary_key=True)
    hashed_key = Column(String(255), nullable=False)
    name = Column(String(100))
    created_at = Column(DateTime, default=datetime.utcnow)
    last_used = Column(DateTime)
    active = Column(Boolean, default=True)
    request_count = Column(String(20), default="0")


def init_db(max_retries: int = 10, delay_seconds: float = 1.0) -> None:
    """
    Initialize database tables.
    Retries a few times to handle the case where Postgres container
    is still starting up when the API starts.
    """
    last_error: OperationalError | None = None

    for _ in range(max_retries):
        try:
            Base.metadata.create_all(bind=engine)
            return
        except OperationalError as exc:
            last_error = exc
            time.sleep(delay_seconds)

    # If we exhausted retries, re-raise the last error for visibility
    if last_error is not None:
        raise last_error


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()