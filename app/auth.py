from fastapi import Security, HTTPException, status, Depends, Header
from fastapi.security import APIKeyHeader
import string
import secrets
from argon2 import PasswordHasher
from typing import Optional
from argon2.exceptions import VerifyMismatchError
from sqlalchemy.orm import Session
import os

from app.database import get_db, APIKey, init_db


# Initialises Argon hasher
# Argon was chosen due to it being known for 
ph = PasswordHasher() 
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

# Bootstrap for first key creation (change)
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "change-immediately")

init_db()


def generate_api_key(name: str = "default") -> tuple[str, str]:
    # Generates a new API key and hashes it
    # Remember to save the plain_key as it's never shown again
    
    plain_key = f"sga_{secrets.token_hex(40)}"
    key_id = secrets.token_hex(8)
    # Hashes key for storage using argon2
    hashed_key = ph.hash(plain_key)
    # Stores metadata
    db_key = APIKey(
        key_id=key_id,
        hashed_key=hashed_key,
        name=name,
        created_at=datetime.utcnow()
    )
    db.add(db_key)
    db.commit()
    db.refresh(db_key)

    return plain_key, key_id


async def verify_api_key(api_key: str = Security(api_key_header), db: Session = Depends(get_db)) -> str:
    # Verifies against stored hashes
    # Returns key_id on success, raises 401 error on failure.
    
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API required in X-API-Key header"
        )

    
    # Query all active keys
    keys = db.query(APIKey).filter(APIKey.active == True).all()
    
    for key_data in keys:
        try:
            ph.verify(key_data.hashed_key, api_key)
            # Update usage stats
            key_data.last_used = datetime.utcnow()
            key_data.request_count = str(int(key_data.request_count or 0) + 1)
            db.commit()
            return key_data.key_id
        except VerifyMismatchError:
            continue
    
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid API key"
    )

async def admin_or_bootstrap(api_key: Optional[str] = Security(api_key_header), admin_secret: Optional[str] = Header(None, alias="X-Admin-Secret"), db: Session = Depends(get_db)):
    # Allows first key creation with admin secret, then require API key
    if admin_secret and admin_secret == ADMIN_SECRET:
        return "bootstrap"
    return await verify_api_key(api_key,db)

def revoke_api_key(key_id: str, db: Session = Depends(get_db)) -> bool:
    """Revoke an API key."""
    key = db.query(APIKey).filter(APIKey.key_id == key_id).first()
    if key:
        key.active = False
        db.commit()
        return True
    return False

def list_api_keys(db: Session = Depends(get_db)):
    """List all keys (admin function)."""
    keys = db.query(APIKey).all()
    return [
        {
            "key_id": k.key_id,
            "name": k.name,
            "created_at": k.created_at,
            "last_used": k.last_used,
            "active": k.active,
            "request_count": k.request_count
        }
        for k in keys
    ]
