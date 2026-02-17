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