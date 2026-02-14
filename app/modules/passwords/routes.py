from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator
from pathlib import Path
import sys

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


router = APIRouter(prefix="/v1/passwords", tags=["Passwords"])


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


@router.post("/generate", response_model=PassphraseResponse)
async def generate_passphrase(request: PassphraseRequest):
    # Generate cryptographically secure passphrase
    #
    # Uses EFF Diceware wordlist (7776 lines of word with secrets.SystemRandom
    # for cryptogprahically secure random number generation

    try:
        if request.type == "diceware":
            generator = DicewareGenerator(settings.diceware_wordlist)
            result = generator.generate(
                num_words=request.words,
                separator=request.separator,
                capitalisation=request.capitalisation,
                include_number=request.include_number,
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
                generation_method="secrets.choice"
            )

        else: # PIN
            import secrets
            pin = ''.join(secrets.choice("0123456789") for _ in range(request.words))
            return PassphraseResponse(
                passphrase=pin,
                word_count=1,
                entropy_bits=3.32 * request.words, # Log2(10) = 3.32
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