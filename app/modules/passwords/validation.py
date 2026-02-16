import math
import hashlib
import httpx
import asyncio

from typing import Dict, List, Optional
from dataclasses import dataclass
from zxcvbn import zxcvbn

if __name__ == "__main__":
    # Calculate project root from this file's location
    current_file = Path(__file__).resolve()
    project_root = current_file.parent.parent.parent.parent
    str_root = str(project_root)
    
    if str_root not in sys.path:
        sys.path.insert(0, str_root)
        print(f"Fixed Python path: added {str_root}")

from app.modules.passwords.breach import BreachChecker
from app.modules.passwords.policy import NCSCPolicyChecker
from app.config import settings

@dataclass
class PasswordAnalysis:
    # For assessing how secure a password is
    password: str
    score: int
    entropy_bits: float
    crack_time_display: str
    crack_time_seconds: float
    patterns: List[Dict]
    feedback: Dict
    policy_validation : Dict
    is_breached: Optional[bool] = None
    breach_status: Optional[bool] = None

class PasswordValidator:
    # Analyses password strength and validates its secureness using multiple techniques:
    # - zxcvbn: Pattern recognition, realistic crack time estimation
    # - Entropy: Shannon entropy calculation

    def __init__(self):
        self.zxcvbn = self._load_zxcvbn()
        self.breach_checker = BreachChecker()
        self.policy_checker = NCSCPolicyChecker()

    def _load_zxcvbn(self):
        return zxcvbn
    
    def analyse(self, password: str, check_breach: bool = True) -> PasswordAnalysis:
        # Password analysis
        # Args:
        #       password: Password to be analysed (is never stored)
        #       check_breach: Whether to check HaveIBeenPwned to validate if its been found in a breach
        # ----------------------------------------------------------------------------------------------

        # zxcvbn analysis (pattern detection)
        z_result = self.zxcvbn(password)

        # Calculate Shannon entropy
        entropy = self._calculate_entropy(password)

        # Check breach status if requested
        breach_info = {"is_breached": None, "breach_status": None}
        if check_breach:
            breach_info = self.breach_checker._check_breach_k_anonymity(password)
        
        policy_result = self.policy_checker.validate(password, user_info)
        
        score_labels = ["very_weak", "weak", "decent", "good", "strong"]

        return PasswordAnalysis(
            password=password, # only held in memory, never logged nor stored
            score=z_result["score"], # 0 - 4 scale
            entropy_bits=entropy,
            crack_time_display=z_result["crack_times_display"]["offline_slow_hashing_1e4_per_second"],
            crack_time_seconds=z_result["crack_times_seconds"]["offline_slow_hashing_1e4_per_second"],
            patterns=self._extract_patterns(z_result),
            feedback=z_result["feedback"],
            is_breached=breach_info["is_breached"],
            breach_status=breach_info["breach_status"],
            policy_validation={
                "valid": policy_result.valid,
                "ncsc_compliant": policy_result.ncsc_compliant,
                "errors": policy_result.errors,
                "warnings": policy_result.warnings,
                "recommendations": policy_result.recommendations
            }
        )
    
    def _calculate_entropy(self, password: str) -> float:
        # Calculate Shannon entropy of password.
        if not password:
            return 0.0

        # Calculate character pool size
        pool_size = 0
        if any(c.islower() for c in password):
            pool_size += 26
        if any(c.isupper() for c in password):
            pool_size += 26
        if any(c.isdigit() for c in password):
            pool_size += 10
        if any(c in "!@#$£%^&*()_+-=[]{}|;:,.<>?"):
            pool_size += 32
        
        if pool_size == 0:
            return 0.0

        # Checks that password isn't one of the 100000 most common passwords
        f = open("100000-most-common-passwords.txt","r")
        if password not in f:
            # Shannon entropy: L * log2(pool_size)
            return len(password) * math.log2(pool_size)
            f.close()
        
        else:
            return 0
            f.close()
    
    def _extract_patterns(self, z_result: Dict) -> List[Dict]:
        # Extract and simplify pattern info
        patterns = []
        for match in z_result.get("sequence", []):
            patterns.append({
                "pattern" : match.get("pattern"),
                "token" : match.get("token"),
                "dictionary_name" : match.get("dictionary_name"),
                "rank" : match.get("rank"), # How common in dictionary
                "guesses_log10" : match.get("guesses_log10")
            })
        
        return patterns
    
    def analyse_sync(
        self,
        password: str,
        user_info : Optional[Dict] = None,
        check_breach: bool = True
    ) -> PasswordAnalysis:
        # Synchronous wrapper for non-async contexts
        try:
            return asyncio.run(self.analyse(password,user_info, check_breach))
        except RuntimeError:
            # If already in async context, run in new thread
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as executor:
                future = executor.submit(
                    asyncio.run,
                    self.analyse(password, user_info, check_breach)
                )
                return future.result()