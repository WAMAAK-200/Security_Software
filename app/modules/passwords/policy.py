import re
from typing import Dict, List, Optional
from dataclasses import dataclass

from app.config import settings

@dataclass
class PolicyValidationResult:
    # Full results
    valid: bool
    ncsc_compliant: bool
    errors: List[str]
    warnings: List[str]
    recommendations: List[str]
    policy_details: Dict


class NCSCPolicyChecker:
    # Validates passwords against NCSC requirements
    #
    # Key requirements:
    # - Minimum 8 characters
    # - Maximum 64 characters (This only exists for rate limiting and preventing DoS attacks)
    # - No complexity requirements
    # - Check against breached, common or easily guessable passwords
    # - No password hints
    # - Support spaces (passphrases)
    # - Limit number of guesses

    def __init__(self):
        self.min_length = 8
        self.max_length = 64

    def validate(self, password: str, user_info: Optional[Dict] = None) -> Dict:
        # Validates password against NCSC requirements
        #
        # Args:
        #       password: Password to validate
        #       user_info: Username and email (to check against password)

        errors = []
        warnings = []

        # Length requirements
        if len(password) < self.min_length:
            errors.append(f"Minimum length is {self.min_length} characters")
        if len(password) > self.max_length:
            errors.append(f"Maximum length is {self.max_length} characters")

        # Check against provided user info - email and username
        if user_info:
            password_lower = password.lower()
            for field, value in user_info.items():
                if value and len(value) > 3 and value.lower() in password_lower:
                    errors.append(f"Password contains user information ({field})")
        
        # NCSC's requirements discourage complexity requirements and don't deem them as necessary
        # Warns against single character type password

        char_types = sum([
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(c in "!@#$£%^&*()_+-=[]{}|;:,.<>?")
        ])
        if char_types < 2 and len(password) < 20:
            warnings.append("Password has a limited character set. Consider either adding a different character type or making your password longer")
        
        # Checks to see if the password is in the list of the 100,000 most common passwords
        f = open("100000-most-common-passwords.txt")
        if password in f:
            errors.append(f"Vulnerable password used")
        
        return {
            "valid" : len(errors) == 0,
            "ncsc_compliant" : len(errors) == 0,
            "errors" : errors,
            "warnings" : warnings,
            "length" : length,
            "recommendations" : self._generate_recommendations(errors, warnings)
        }
    
    def _generate_recommendations(self, errors: List, warnings: List) -> List[str]:
        # Generates actionable recommendations
        recommendations = []

        if "Minimum length" in str(errors):
            recommendations.append("Use a longer password or a passphrase: 3+ random words (e.g. houseskyscrapercat)")
        if "Maximum length" in str(errors):
            recommendations.append("Don't use a password that's too long")
        if "user information" in str(errors):
            recommendations.append("Don't use any personal information in your password")
        if "Vulnerable password" in str(errors):
            recommendations.append("Do not use a common password that can easily be guessed. If you're low on ideas use a passphrase made up of 3+ random words (e.g. houseskyscrapercat)")
            
