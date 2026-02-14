import secrets
import string
from pathlib import Path 
from typing import List
import math


class DicewareGenerator:
    # Cryptographically secure passphrase generation using EFF wordlist
    
    def __init__(self, wordlist_path: Path = None):
        if wordlist_path is None:
            wordlist_path = Path(__file__).parent.parent.parent.parent / "data" / "wordlists" / "eff_large.txt"

        self.wordlist_path = wordlist_path
        self.words = self._load_wordlist()
        self.rng = secrets.SystemRandom()

        def _load_wordlist(self) -> List[str]:
            # EFF large wordlist: 7776 lines of words, 12.9 bits entropy per word
            if not self.wordlist_path.exists():
                # Download or use a built-in one
                raise FileNotFoundError(f"Wordlist not found: {self.wordlist_path}")
            
            with open(self.wordlist_path, 'r') as f:
                return [line.strip() for line in f if line.strip()]
    
    def generate(
        self,
        num_words: int = 6,
        separator: str = "-",
        capitalisation: str = "random", # "random", "title", "none"
        include_number: bool = False
    ) -> dict:
        # Generate passphrase with full metadata

        if num_words < 4:
            raise ValueError("Minimum 4 words for security (51.6 bits entropy)")
        
        if num_words > 20:
            raise ValueError("Maximum 20 words (DoS prevention)")
        
        # Core generation: close to true random
        selection = [self.rng.choice(self.words) for _ in range(num_words)]

        # Capitalisation
        if capitalisation == "random":
            selection = [
                word.upper() if self.rng.choice([True, False]) else word
                for word in selection
            ]
        
        elif capitalisation == "title":
            selection = [word.title() for word in selection]
        
        ## Number insertion
        if include_number:
            pos = self.rng.randint(0, len(selection))
            num = self.rng.randint(0,99)
            selection.insert(pos, str(num))
        
        passphrase = separator.join(selection)
        entropy = self.calculate_entropy(num_words, include_number)

        return {
            "passphrase" : passphrase,
            "word_count" : num_words,
            "separator" : separator,
            "capitalisation" : capitalisation,
            "includes_number" : include_number,
            "entropy_bits" : round(entropy, 1),
            "crack_time_offline_fast" : self._estimate_crack_time(entropy, 1e12), # 1 trillion guesses/sec (hashcat)
            "crack_time_offline_slow" : self._estimate_crack_time(entropy, 1e6), # 1 million guesses/sec
            "wordlist_source" : "EFF Large (7776 words)",
            "generation_method" : "secrets.SystemRandom"
        }
    
    def calculate_entropy(self, num_words: int, include_number: bool = False) -> float:
        # Calculate entropy: log2(wordlist_size ^ num_words) 
        word_entropy = math.log2(len(self.words) ** num_words)
        if include_number:
            word_entropy += math.log2(100 * (num_words + 1)) # 100 numbers, (n+1 positions)
        
        return word_entropy
    
    def _estimate_crack_time(self, entropy_bits: float, guesses_per_second: float) -> str:
        # Human readable crack time estimation
        total_guesses = 2 ** entropy_bits
        seconds = total_guesses / guesses_per_second

        # Humanise
        if seconds < 1:
            return "Instantly"
        
        elif seconds < 60:
            return f"{int(seconds)} seconds"
        
        elif seconds < 3600:
            return f"{int(seconds / 60)} minutes"

        elif seconds < 86400:
            return f"{int(seconds / 3600)} hours"

        elif seconds < 31536000:
            return f"{int(seconds / 86400)} days"

        elif seconds < 3153600000:
            return f"{int(seconds / 31536000)} years"

        elif seconds < 315360000000:
            return f"{int(seconds / 3153600000)} centuries"
        
        else:
            return "Never"

class RandomPasswordGenerator:
    # Alternate password generation method

    def __init__(self):
        self.rng = secrets.SystemRandom()

    
    def generate(
        self,
        length: int = 16,
        include_upper: bool = True,
        include_lower: bool = True,
        include_digits: bool = True,
        include_special: bool = True
    ) -> dict:
        if length < 12:
            raise ValueError("Minium 12 characters")
        
        alphabet = ""
        if include_lower:
            alphabet += string.ascii_lowercase
        
        if include_upper:
            alphabet += string.ascii_uppercase
        
        if include_digits:
            alphabet += string.digits
        
        if include_special:
            alphabet += "!@#$£%^&*()_+-=[]{}|;:,.<>?"
        
        if not alphabet:
            raise ValueError("At least one character type required")
        
        # Ensure a least one of each required type
        password = []
        if include_lower:
            password.append(self.rng.choice(string.ascii_lowercase))
        if include_upper:
            password.append(self.rng.choice(string.ascii_uppercase))
        if include_digits:
            password.append(self.rng.choice(string.digits))
        if include_special:
            password.append(self.rng.choice("!@#$£%^&*"))
        
        # Fill remainder
        password.extend(self.rng.choices(alphabet, k=length - len(password)))

        # Shuffles to avoid predictable positions
        self.rng.shuffle(password)

        final_pass = ' '.join(password)

        # Calculate entropy (simplified for random)
        entropy = math.log2(len(alphabet) ** length)

        return {
            "password" : final_password,
            "length" : length,
            "entropy_bits" : round(entropy, 1),
            "character_set_size" : len(alphabet),
            "crack_time_offline" : self._estimate_crack_time(entropy, 1e12),
            "warning" : "Passphrases will be easier to remember than random passwords"
        }

    def _estimate_crack_time(self, entropy_bits: float, guesses_per_second: float) -> str:
        # Same as Diceware
        total_guesses = 2 ** entropy_bits
        seconds = total_guesses / guesses_per_second

        if seconds < 1:
            return "Instantly"
        
        elif seconds < 60:
            return f"{int(seconds)} seconds"
        
        elif seconds < 3600:
            return f"{int(seconds / 60)} minutes"

        elif seconds < 86400:
            return f"{int(seconds / 3600)} hours"

        elif seconds < 31536000:
            return f"{int(seconds / 86400)} days"

        elif seconds < 3153600000:
            return f"{int(seconds / 31536000)} years"

        elif seconds < 315360000000:
            return f"{int(seconds / 3153600000)} centuries"
        
        else:
            return "Never"

