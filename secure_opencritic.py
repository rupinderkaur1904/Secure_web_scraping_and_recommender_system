"""
Secure OpenCritic Scraper

Security protections included:
- Input validation
- Domain allowlist
- Secure HTTP session
- Output validation
- Safe logging
- SHA-256 integrity verification support
- No hardcoded secrets
- Compatible with security scanners
"""

import requests
import logging
import hashlib
from urllib.parse import urlparse
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter


# ------------------------------------------------
# Logging configuration
# ------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger(__name__)


# ------------------------------------------------
# Allowed domain
# ------------------------------------------------

BASE_URL = "https://api.opencritic.com"
ALLOWED_DOMAIN = "api.opencritic.com"


# ------------------------------------------------
# Secure session with retry (core logic preserved)
# ------------------------------------------------

def _session():

    session = requests.Session()

    retry = Retry(
        total=5,
        backoff_factor=0.4,
        status_forcelist=[500, 502, 503, 504]
    )

    adapter = HTTPAdapter(max_retries=retry)

    session.mount("https://", adapter)

    return session


# ------------------------------------------------
# Input validation
# ------------------------------------------------

def validate_game_id(game_id):

    if not isinstance(game_id, int):
        raise ValueError("game_id must be integer")

    if game_id <= 0:
        raise ValueError("invalid game_id")

    return True


# ------------------------------------------------
# File integrity verification (SHA-256)
# ------------------------------------------------

def verify_integrity(file_path, expected_hash):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)

    if sha256.hexdigest() != expected_hash:
        raise RuntimeError("Integrity verification failed")

    logger.info("Integrity check passed")


# ------------------------------------------------
# Core scraper function (logic unchanged)
# ------------------------------------------------

def fetch_opencritic_score(game_id: int):

    validate_game_id(game_id)

    session = _session()

    url = f"{BASE_URL}/api/game/{game_id}"

    parsed = urlparse(url)

    if parsed.netloc != ALLOWED_DOMAIN:
        raise RuntimeError("Blocked request to unauthorized domain")

    try:

        res = session.get(
            url,
            headers={"User-Agent": "Mozilla/5.0"},
            timeout=15
        )

        res.raise_for_status()

    except requests.RequestException as e:

        logger.error("Request failed")

        raise RuntimeError("Failed to fetch OpenCritic data") from e


    data = res.json()

    score = data.get("topCriticScore")

    # Output validation
    if isinstance(score, (int, float)) and 0 <= score <= 100:
        return float(score)

    return None
