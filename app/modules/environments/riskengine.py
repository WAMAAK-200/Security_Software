import math
from typing import Dict, List, Tuple
from dataclasses import asdict

from app.modules.environments.models import SecurityEnvironment, SecurityMaturityLevel



class RiskEngine:
    # -----------------------------------------------------------------------
    # Calculates risk scores based on password strength + environment context

    # Risk = Threat * Vulnerability * Impact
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
        
        # MFA blocks stuffing even with correct password
        mfa_protection = environment.mfa_adoption_rate

        # Success rate: exposed credentials * (1 - MFA adoption)
        success_rate = credential_exposed * (1 - mfa_protection)

        # Industry adjustment
        industry_mult = self.INDUSTRY_MULTIPLIERS.get(environment.industry, 1.0)

        # Final risk score: (0-100)
        risk_score = min(100, success_rate * reuse_prob * 100 * industry_mult)

        return {
            "attack_type" : "credential_stuffing",
            "risk_score" : round(risk_score, 1),
            "likelihood" : self.__score_to_likelihood(risk.score),
            "impact" : "high" if environment.compliance_reqs else "medium",
            "factors" : {
                "password_reuse_probability" : round(reuse_prob, 2),
                "credential_exposed" : credential_exposed,
                "mfa_adoption_rate" : environment.mfa_adoption_rate,
                "industry_multiplier" : industry_mult
            },

        }


    def calc_brute_force_risk(
        self,
        password_strength: Dict,
        environment: SecurityEnvironment)->Dict:

            # Risk of a successful brute force attack
            # This is dependent on the following:
            # - Password entropy (how difficult it is to guess)
            #   - This can also be influenced by whether or not it's in the top 100k most common passwords
            #   - E.g. passwords such as "qwerty", "123456" and "london" would have a higher entropy due to being extremely common
            #
            # - Rate limiting (assumed present if policy strength is >= 3 )
            #
            # Account lockout (Assumed present in larger and more mature businesses/organisations where this is typically standard)

            entropy = password_strength.get("entropy_bits", 0)

            # Crack time in days
            crack_time_days = password_strength.get("crack_time_seconds", 0) / 86400

            # Rate limiting effectiveness
            if environment.password_policy_strength >= 3:
                rate_limit_effectiveness = 0.9 # 90% reduction
            else:
                rate_limit_effectiveness = 0.3 # 30% reduction
            
            # Risk inversely proportional to crack time
            if crack_time_days < 1:
                base_risk = 90 # Crackable in <1 day
            elif crack_time_days < 30:
                base_risk = 50 # Crackable in <1 month
            elif crack_time_days < 365:
                base_risk = 20 # Crackable in <1 year
            else:
                base_risk = 5 # > 1 year
            
            # Apply rate limiting
            adjusted_risk = base_risk * (1 - rate_limit_effectiveness)
            return {
                "attack_type" : "online_brute_force",
                "risk_score" : round(adjusted_risk, 1),
                "likelihood" : self._score_to_likelihood(adjusted_risk),
                "impact" : "medium",
                "factors" : {
                    "estimated_crack_time_days" : round(crack_time_days, 1),
                    "rate_limiting_effectiveness" : rate_limit_effectiveness 
                }
            }
    
    def calc_overall_risk(self, password_strength: Dict, environment: SecurityEnvironment) -> Dict:
        # aggregate risk across attack vectors

        stuffing = self.calc_credential_stuffing_risk(password_strength,environment)
        brute = self.calc_brute_force_risk(password_strength,environment)

        # Weighted aggregate
        aggregate = (stuffing["risk_score"] * 0.7) + (brute["risk_score"] * 0.3)

        # Maturity bonus: generally, mature orgs have better detection & response and therefore are better at reducing risk
        maturity_bonus = 0
        if environment.mean_detect_time and environment.mean_detect_time < 24:
            maturity_bonus -= 10 # Fast detection reduces impact
        
        final_score = max(0, min(100, aggregate + maturity_bonus))

        return {
            "overall_risk_score" : round(final_score, 1),
            "risk_level" : self._score_to_level(final_score),
            "attack_vectors" : [stuffing, brute],
            "environment_maturity" : self._assess_maturity(environment),
            "recommended_priority" : self._prioritise_fixes(final_score, environment)
        }

        def _score_to_likelihood(self, score: float) -> str:
            if score >= 70: return "high"
            elif score >= 40: return "medium"
            elif score >= 10: return "low"
            else: return "negligble"

        def _score_to_level(self, score: float) -> str:
            if score >= 80: return "critical"
            elif score >= 60: return "high"
            elif score >= 40: return "medium"
            elif score >= 20: return "moderate"
            else: return "low"
        
        def _assess_maturity(self, env: SecurityEnvironment) -> Dict:
            # Assess org's security maturity level - how in depth/developed it is
            score = 0

            # MFA adoption (0-2 points)
            if env.mfa_adoption_rate >= 0.9: score += 2
            elif env.mfa_adoption_rate >= 0.5: score += 1

            # Password policy (0-2 points)
            if env.password_policy_strength >= 4: score += 2
            if env.password_policy_strength >= 2 : score += 1

            # Breach checking (0-1 point)
            if env.breach_checking_enabled: score += 1

            # Detection/response time (0-2 points)
            if env.mean_detect_time and env.mean_detect_time < 24: score += 1
            if env.mean_respond_time and env.mean_respond_time < 48: score += 1

            # Map to CMMI levels
            if score >= 6: level = SecurityMaturityLevel.OPTIMISING
            elif score >= 5: level = SecurityMaturityLevel.QUANTITATIVE
            elif score >= 3: level = SecurityMaturityLevel.DEFINED
            elif score >= 2: level = SecurityMaturityLevel.MANAGED
            else: level = SecurityMaturityLevel.INITIAL

            return {
                "current_level" : level.name,
                "score" : score,
                "max_score" : 8,
                "gaps" : self._identity_gaps(env)
            }

        def _identity_gaps(self, env: SecurityEnvironment) -> List[str]:
            gaps = []

            if env.mfa_adoption_rate < 0.5:
                gaps.append(f"Low MFA adoption ({env.mfa_adoption_rate:.0%})")
            
            if not env.breach_checking_enabled:
                gaps.append("No breach checking implemented")

            if env.password_policy_strength < 3:
                gaps.append("Weak password policy")

            return gaps
        
        def _prioritise_fixes(self, risk_score: float, env: SecurityEnvironment) -> List[Dict]:
            # Generate prioritised improvement roadmap
            fixes = []

            # Critical MFA: if risk is high and adoption low
        if risk_score > 60 and env.mfa_adoption_rate < 0.5:
            fixes.append({
                "action": "Implement MFA organization-wide",
                "impact": "Critical",
                "effort": "Medium",
                "cost_estimate": "$5-10/user/month",
                "risk_reduction": 60
            })
        
        # High: Breach checking
        if not env.breach_checking_enabled:
            fixes.append({
                "action": "Deploy breach checking (HaveIBeenPwned API)",
                "impact": "High",
                "effort": "Low",
                "cost_estimate": "Free (API) to $500/month (enterprise)",
                "risk_reduction": 40
            })
        
        # Medium: Password manager
        if env.password_manager_adoption < 0.3:
            fixes.append({
                "action": "Deploy enterprise password manager",
                "impact": "High",
                "effort": "Medium",
                "cost_estimate": "$3-6/user/month",
                "risk_reduction": 50
            })