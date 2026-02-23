from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path

class Settings(BaseSettings):
    # App
    app_name: str = "Security Hub API"
    debug: bool = False

    # Security
    max_pass_length: int = 128 # Sets a password limit to prevent DoS attacks
    rate_limit_reqs: int = 100 # Per minute
    rate_limit_win: int = 60 # Per seconds

    # External APIs
    hibp_api_base: str = "https://api.pwnedpasswords.com"
    hibp_timeout: float = 5.0

    # Wordlists
    diceware_wordlist: Path = Path("data/wordlists/eff_large.txt")

    # Database
    database_url: str = "postgresql+psycopg2://localhost/security_hub"  # or read from env

    supabase_url: str = ""
    supabase_key: str = ""

    # Configs the model class in Pydantic V2
    model_config = SettingsConfigDict(
        case_sensitive=False 
    )

settings = Settings()