from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Dict, List, Optional

from app.modules.environments.models import DEFAULT_ENVS, SecurityEnvironment
from app.modules.environments.riskengine import RiskEngine
from app.modules.passwords.validation import PasswordValidator

router = APIRouter(prefix="/v1/environments", tags=["Environments"])

risk_engine = RiskEngine()
password_validator = PasswordValidator()

class SimulateRequest(BaseModel):
    password: str = Field(..., max_length=128, description="Password to evaluate")
    env_id: str = Field(default="basic_small_business", pattern="^(personal|basic_small_business|datacollecting_small_business|large_enterprise|custom)$")
    custom_env: Optional[Dict] = None # If environment_id="custom"


class SimulateResponse(BaseModel):
    environment: Dict
    password_analysis: Dict
    risk_assessment: Dict
    recommendations: List[Dict]

@router.post("/simulate",response_model=SimulateResponse)
async def simulate_environment(request: SimulateRequest):
    # Simulate how a password performs in a specific security environment
    # Returns risk scores, attack scenarios, and improvement recommendations

    # Get environment
    if request.env_id == "custom":
        if not request.custom_env:
            raise HTTPException(400, "custom_env required when env_id='custom'")
            env = SecurityEnvironment(**request.custom_env)
    else:
        env = DEFAULT_ENVIRONMENTS.get(request.environment_id)
        if not env:
            raise HTTPException(404, f"Unknown environment: {request.environment_id}")

    # Analyse password
    password_result = await password_analyser.analyse(password=request.password, check_breach=True)

    # Convert to dict for risk engine
    password_dict = {
        "score" : password_result.score,
        "entropy_bits" : password_result.entropy_bits,
        "breach_status" : password_result.breach_status
    }

    # Calculate risk
    risk = risk_engine.calc_overall_risk(password_dict, env)

    return SimulateResponse(
        environment={
            "name": env.name,
            "size": env.size.value,
            "user_count": env.user_count,
            "mfa_adoption": env.mfa_adoption_rate,
            "industry": env.industry
        },
        password_analysis={
            "score": password_result.score,
            "score_label": password_result.score_label,
            "entropy_bits": password_result.entropy_bits,
            "breach_status": password_result.breach_status
        },
        risk_assessment=risk,
        recommendations=risk["recommended_priority"]
    )

@router.get("/list")
async def list_environments():
    """List available pre-defined environments for simulation."""
    return {
        "environments": [
            {
                "id": key,
                "name": env.name,
                "description": self._describe_environment(env)
            }
            for key, env in DEFAULT_ENVIRONMENTS.items()
        ]
    }


def _describe_environment(self, env: SecurityEnvironment) -> str:
    # Generate human-readable description.
    mfa_pct = int(env.mfa_adoption_rate * 100)
    return f"{env.user_count} users, {mfa_pct}% MFA, {env.industry} industry"


class CompareRequest(BaseModel):
    password: str = Field(..., max_length=128)
    environment_ids: List[str] = Field(default=["personal", "small_business_typical", "enterprise_mature"])


@router.post("/compare")
async def compare_environments(request: CompareRequest):
    # --------------------------------------------------
    # Compare password risk across multiple environments.
    # Shows how context changes security outcomes.
    
    results = []
    
    for i in request.environment_ids:
        env = DEFAULT_ENVIRONMENTS.get(i)
        if not env:
            continue
        
        # Reuse simulation logic
        password_result = await password_analyser.analyse(
            password=request.password,
            check_breach=True
        )
        
        password_dict = {
            "score": password_result.score,
            "entropy_bits": password_result.entropy_bits,
            "breach_status": password_result.breach_status
        }
        
        risk = risk_engine.calculate_overall_risk(password_dict, env)
        
        results.append({
            "environment": env.name,
            "risk_score": risk["overall_risk_score"],
            "risk_level": risk["risk_level"],
            "key_factor": self._key_risk_factor(env, risk)
        })
    
    return {
        "password_strength": password_result.score_label,
        "environment_comparison": results,
        "insight": self._generate_insight(results)
    }


def _key_risk_factor(self, env: SecurityEnvironment, risk: Dict) -> str:
    # Identify primary risk driver for this environment.
    vectors = risk["attack_vectors"]
    stuffing = next((v for v in vectors if v["attack_type"] == "credential_stuffing"), None)
    
    if stuffing and stuffing["risk_score"] > 50:
        return f"High credential stuffing risk due to {stuffing['factors']['password_reuse_probability']:.0%} password reuse"
    
    return "Moderate risk across all vectors"


def _generate_insight(self, results: List[Dict]) -> str:
    # Generate educational insight from comparison.
    scores = [r["risk_score"] for r in results]
    max_diff = max(scores) - min(scores)
    
    if max_diff > 40:
        return "Same password, vastly different risk: environment matters more than password strength"
    elif max_diff > 20:
        return "Environment context significantly changes risk profile"
    else:
        return "Consistent risk across environments: password strength is dominant factor"
