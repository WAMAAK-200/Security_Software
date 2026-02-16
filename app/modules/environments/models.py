from dataclasses import dataclass
from typing import Dict, List, Optional, Literal
from enum import Enum


class OrgSize(str, Enum):
    PERSONAL = "personal"
    SMALL_BUSINESS = "small_business" # 2-50 users
    MEDIUM_BUSINESS = "medium_business" # 50-500 users
    ENTERPRISE = "enterprise" # 500+ users


class SecurityMaturityLevel(int, Enum):
    INITIAL = 1         # reactive
    MANAGED = 2         # Basic policies + some automation
    DEFINED = 3         # Standardised, organisation wide
    QUANTITATIVE = 4    # Measured, data driven
    OPTIMISING = 5      # Continuous improvement, proactive


@dataclass
class SecurityEnvironment:
    # Represents an organisation's security posture
    # Used to contextualise password risk

    name: str
    size: OrgSize
    user_count: int

    # Authentication factors
    mfa_adoption_rate: float # 0.0 to 1.0
    password_manager_adoption: float # 0.0 to 1.0
    sso_usage: float # Single sign-in coverage

    # Policy strictness
    password_policy_strength: int # 1-5 scale
    breach_checking_enabled: bool

    # Threat exposure
    internet_facing: bool   # Public services
    industry: str   # healthcare, finance, tech, etc.
    compliance_reqs: List[str]  # Privacy laws, e.g. GDPR and DPA

    # Historical data (for trend analysis)
    previous_breaches: int  # How many times has it been breached
    mean_detect_time: Optional[float]   # hours
    mean_respond_time: Optional[float]  # hours


# Pre-defined environments to be used for educational purposes
DEFAULT_ENVS = {
    "personal" : SecurityEnvironment(
        name="Joe Bloggs",
        size=OrgSize.PERSONAL,
        user_count=1,
        mfa_adoption_rate=0.3,
        password_manager_adoption=0.2,
        sso_usage=0.0,
        password_policy_strength=1,
        breach_checking_enabled=False,
        internet_facing=True,
        industry="personal",
        compliance_reqs=[],
        previous_breaches=0,
        mean_detect_time=None,
        mean_respond_time=None

    ),

    "basic_small_business" : SecurityEnvironment(
        name="Corner Shop",
        size=OrgSize.SMALL_BUSINESS,
        user_count=25,
        mfa_adoption_rate=0.2,   # 20% use MFA
        password_manager_adoption=0.1,
        sso_usage=0.0,
        password_policy_strength=0.1,
        breach_checking_enabled=False,
        internet_facing=True,
        industry="general",
        compliance_reqs=[],
        previous_breaches=0,
        mean_detect_time=72.0,  # 3 days
        mean_respond_time=168.0 # 1 week

    ),

    "datacollecting_small_business" : SecurityEnvironment(
        name="Dental Clinic",
        size=OrgSize.SMALL_BUSINESS,
        user_count=15,
        mfa_adoption_rate=0.6,
        password_manager_adoption=0.3,
        sso_usage=0.2,
        password_policy_strength=3,
        breach_checking_enabled=True,
        internet_facing=False,
        industry="healthcare",
        compliance_reqs=["GDPR","DPA"],
        previous_breaches=0,
        mean_detect_time=24.0,
        mean_respond_time=48.0
    ),

    "large_enterprise" : SecurityEnvironment(
        name="Tech Company",
        size=OrgSize.ENTERPRISE,
        user_count=5000,
        mfa_adoption_rate=0.95,
        password_manager_adoption=0.8,
        sso_usage=0.9,
        password_policy_strength=4,
        breach_checking_enabled=True,
        internet_facing=True,
        industry="technology",
        compliance_reqs=["GDPR","DPA"],
        previous_breaches=1,
        mean_detect_time=4.0, # 4 hours
        mean_respond_time=8.0 # 8 hours
    )
}