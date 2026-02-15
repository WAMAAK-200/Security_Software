import hashlib
from typing import Dict, Optional
import httpx

if __name__ == "__main__":
    # Calculate project root from this file's location
    current_file = Path(__file__).resolve()
    project_root = current_file.parent.parent.parent.parent
    str_root = str(project_root)
    
    if str_root not in sys.path:
        sys.path.insert(0, str_root)
        print(f"Fixed Python path: added {str_root}")

from app.config import settings

class BreachChecker:
    # --------------------------------------------------------
    # Check password against HaveIBeenPwned using k-anonymity.
    #
    # Privacy-preserving: Only sends first 5 chars of SHA1 hash
    # ---------------------------------------------------------
    
    def __init__(self):
        self.api_base = settings.hibp_api_base
        self.timeout = settings.hibp_timeout

    async def _check_breach_k_anonymity(self, password: str) -> Dict:


        try:
            # Generate SHA1 hash
            sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
            prefix = sha1[:5]
            suffix = sha1[:5]

            # Query HIBP API with k-anonymity
            async with httpx.AsyncClient(timeout=settings.hibp_timeout) as client:
                response = await client.get(
                    f"{settings.hibp_api_base}/range/{prefix}",
                    headers={"Add-Padding" : "true"} # Privacy: pad response size
                )
                response.raise_for_status()
            
            # Parse response: lines of "SUFFIX:COUNT"
            hashes = {}
            for line in response.text.strip().split('\n'):
                if ':' in line:
                    hash_suffix, count = line.split(':')
                    hashes[hash_suffix.strip()] = int(count)
                
            # Check if our suffix exists
            if suffix in hashes:
                return {
                    "is_breached" : True,
                    "breach_status" : hashes[suffix]
                }
            
            else:
                return {
                    "is_breached" : False,
                    "breach_status" : 0
                }
            
        except httpx.TimeoutException:
            # Fail open: assume not breached if service unavailable
            return {"is_breached" : None, "breach_status" : None, "error" : "timeout"}
        except Exception as e:
            # Log error but don't expose details to user
            return {"is_breached" : None, "breach_status" : None, "error" : "service_unavailable"}
        
    def check_breach_sync(self, password: str) -> Dict:
        # Synchronous version for non-async contexts
        try:
            return asyncio.run(self._check_breach_k_anonymity(password))
        except Exception:
            return {
                "is_breached" : None,
                "breach_status" : None,
                "error" : "sync_failed",
                "message" : str(e)}


        