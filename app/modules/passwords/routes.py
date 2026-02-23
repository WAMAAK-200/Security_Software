from fastapi import APIRouter, HTTPException, Depends, Request
from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, Any
import math
from pathlib import Path
import sys
import secrets
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded


if __name__ == "__main__":
    # Calculate project root from this file's location
    current_file = Path(__file__).resolve()
    project_root = current_file.parent.parent.parent.parent
    str_root = str(project_root)
    
    if str_root not in sys.path:
        sys.path.insert(0, str_root)
        print(f"Fixed Python path: added {str_root}")

# After path fix, before other imports
print(f"Python path: {sys.path[:2]}")
print(f"Can see app? {Path('app').exists()}")
print(f"Can see generation.py? {(Path(__file__).parent / 'generator.py').exists()}")

from app.modules.passwords.generation import DicewareGenerator, RandomPasswordGenerator
from app.config import settings
from app.modules.passwords.validation import PasswordValidator
from app.modules.passwords.policy import NCSCPolicyChecker
from app.auth import verify_api_key, generate_api_key, revoke_api_key, list_api_keys, get_db

from sqlalchemy.orm import Session

router = APIRouter(prefix="/v1/passwords", tags=["Passwords"])
analyser = PasswordValidator()
policy_validator = NCSCPolicyChecker()
limiter = Limiter(key_func=get_remote_address)

class PassphraseRequest(BaseModel):
    type: str = Field(default="diceware", pattern="^(diceware|random|pin)$")
    words: int = Field(default=6, ge=4, le=20)
    separator: str = Field(default="-", max_length=5)
    capitalisation: str = Field(default="random", pattern="^(random|title|none)$")
    include_number: bool = False

    @field_validator('separator')
    def validate_separator(cls, v):
        # Prevent injection in generated passwords
        forbidden = ['\n', '\r', '\t', '\\', '"',"'"]
        if any(c in v for c  in forbidden):
            raise ValueError("Separator contains forbidden characters")
        return v

class PassphraseResponse(BaseModel):
    passphrase: str
    word_count: int
    entropy_bits: float
    crack_time_offline_fast: str
    crack_time_offline_slow: str
    generation_method: str

class AnalyseRequest(BaseModel):
    password: str = Field(..., max_length=128)
    check_breach: bool = True
    user_context: Optional[Dict] = Field(default=None, description="username, email, etc.")

class AnalyseResponse(BaseModel):
    score: int
    score_label: str
    entropy_bits: float
    crack_time_display: str
    crack_time_seconds: float
    patterns_detected: list[Dict]
    feedback: dict[str, Any]
    breach_status: dict[str, Any]
    policy_validation: dict[str, Any]


class PolicyCheckRequest(BaseModel):
    current_policy: str
    organisation_type: Optional[str] = "general"

# ------------ Protected Endpoints with Rate Limiting --------------

@router.post("/generate", response_model=PassphraseResponse)
@limiter.limit("10/minute")
async def generate_passphrase(request: Request, body: PassphraseRequest, _ : str = Depends(verify_api_key)):
    # Generate cryptographically secure passphrase
    #
    # Uses EFF Diceware wordlist (7776 lines of word with secrets.SystemRandom
    # for cryptogprahically secure random number generation

    try:
        if body.type == "diceware":
            generator = DicewareGenerator(settings.diceware_wordlist)
            result = generator.generate(
                num_words=body.words,
                separator=body.separator,
                capitalisation=body.capitalisation,
                include_number=body.include_number,
            )

            return PassphraseResponse(
                passphrase=result["passphrase"],
                word_count=result["word_count"],
                entropy_bits=result["entropy_bits"],
                crack_time_offline_fast=result["crack_time_offline_fast"],
                crack_time_offline_slow=result["crack_time_offline_slow"],
                generation_method=result["generation_method"]
            )
        
        elif request.type == "random":
            gen = RandomPasswordGenerator()
            result = gen.generate(length=request.words * 4) # Approximate
            return PassphraseResponse(
                passphrase=result["password"],
                entropy_bits=result["entropy_bits"],
                crack_time_offline_fast=result["crack_time_offline"],
                crack_time_offline_slow="N/A",
                generation_method="secrets.choice (CSPRNG)"
            )

        else: # PIN
            pin = ''.join(secrets.choice("0123456789") for _ in range(request.words))
            return PassphraseResponse(
                passphrase=pin,
                word_count=1,
                entropy_bits=3.32 * body.words, # Log2(10) = 3.32
                crack_time_offline_fast="Instantly (PINs require rate limiting)",
                crack_time_offline_slow="Instantly",
                generation_method="secrets.choice"
            )

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError:
        raise HTTPException(
            status_code=500,
            detail="Wordlist not found"
        )


@router.get("/wordlist/info")
async def wordlist_info():
    # Explains wordlist source and entropy.
    generator = DicewareGenerator(settings.diceware_wordlist)
    return {
        "source" : "Electronic Frontier FOundation (EFF)",
        "word_count" : len(generator.words),
        "bits_per_word" : round(math.log2(len(generator.words)), 2),
        "total_combinations_6_words" : len(generator.words) ** 6,
        "recommended_minimum" : "6 words (77.5 bits)",
        "paranoid_minimum" : "8 words (103.4 bits)"
    }



@router.post("/analyse", response_model=AnalyseResponse)
@limiter.limit("10/minute")
async def analyse_password(request: AnalyseRequest):

    # Password analysis,
    #
    # Combines zxcvbn pattern detection, entropy calculation, breach checking and NCSC policy validation

    try:
        result = await analyser.analyse(
            password=request.password,
            user_info=request.user_context,
            check_breach=request.check_breach
        )

        return AnalyseResponse(
            score=result.score,
            score_label=result.score_label,
            entropy_bits=result.entropy_bits,
            crack_time_display=result.crack_time_display,
            crack_time_seconds=result.crack_time_seconds,
            patterns_detected=result.patterns,
            feedback=result.feedback,
            breach_status=result.breach_status,
            policy_validation=result.policy_validation
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

# ------------------ Admin Endpoints (Stricter Rate Limits) -----------------------------
@router.post("/admin/keys")
async def create_key(name: str = "default", db: Session = Depends(get_db), _: str = Depends(verify_api_key)):

    plain_key, key_id = generate_api_key(name)
    return {
        "key" : plain_key,
        "key_id" : key_id,
        "name" : name,
        "warning" : "NOTE: This key will not be shown again. Store it securely and do not share it anywhere"
    }

@router.get("/admin/keys")
async def get_keys(
    db: Session = Depends(get_db),
    _: str = Depends(verify_api_key)
):
    """List all API keys (metadata only, not the keys themselves)."""
    return list_api_keys(db)

@router.delete("/admin/keys/{key_id}")
async def delete_key(
    key_id: str,
    db: Session = Depends(get_db),
    _: str = Depends(verify_api_key)
):
    """Revoke an API key."""
    success = revoke_api_key(key_id, db)
    if success:
        return {"message": f"Key {key_id} revoked"}
    raise HTTPException(404, "Key not found")



# Force Pydantic to rebuild models
AnalyseRequest.model_rebuild()
AnalyseResponse.model_rebuild()