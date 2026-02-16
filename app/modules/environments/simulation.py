import math
from typing import Dict, List, Tuple
from dataclasses import asdict

from app.modules.environments.models import SecurityEnvironment, SecurityMaturityLevel



class RiskEngine:
    # -----------------------------------------------------------------------
    # Calculates risk scores based on password strength + environment context

    # Risk = Threat x Vulnerability x Impact
    # ------------------------------------------------------------------------

    # Industry-specific breach likelihood multipliers
    # The higher the number, the higher the target value
    # Baseline = 1.0
    INDUSTRY_MULTIPLIERS = {
        "healthcare": 1.5,
        "finance": 2.0,
        "technology":1.2,
        "retail": 1.3,
        "personal": 0.8,
        "general": 1.0
    }

    def __init__(self):
        pass

    def calc_credential_stuffing_risk(
        self,
        password_strength: Dict,
        environment: SecurityEnvironment
    ) -> Dict:

        # -----------------------------------------------------------
        # Risk of of a successful credential stuffing attack

        # Factors:
        # - Password reuse likelihood (inverse of manager adoption)
        # - Breach exposure (Is password in HaveIBeenPwned?)
        # - MFA protection (What % of accounts have been protected?)

        # -------------------------------------------------------------

        # Base probability: weak passwords; reused more often
        reuse_prob = 1 - environment.password_manager_adoption

        # If password is breached, attacker 100% has it
        if password_strength.get("breach_status", {}).get("is_breached"):
            credential_exposed = 1.0
        else:
            # Estimate: common passwords likely are reused even if not breached
            if password_strength.get("score", 0) <= 2:
                credential_exposed = 0.3 # 30% reuse chance
            
            else:
                credential_exposed = 0.05 # 5% chance for stronger passwords

        
        