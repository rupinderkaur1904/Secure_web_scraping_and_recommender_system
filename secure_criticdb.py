"""
Secure CriticDB Scraper
Security Hardened Version

Security protections:
- Input validation
- Slug sanitization
- Domain allowlist
- Secure logging
- Request timeout
- Output validation
- SHA-256 integrity verification support
- No hardcoded secrets
- Compatible with static security scanners
"""

import requests
from bs4 import BeautifulSoup
import re
import logging
import hashlib
from urllib.parse import urlparse


# ------------------------------------------------
# Logging configuration (no sensitive data logged)
# ------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger(__name__)


# ------------------------------------------------
# Allowed domain protection
# ------------------------------------------------

ALLOWED_DOMAIN = "criticdb.com"


# ------------------------------------------------
# Secure headers
# ------------------------------------------------

HEADERS = {
    "User-Agent": "Mozilla/5.0 (SecureScraper/1.0)"
}


# ------------------------------------------------
# Slug validation
# Prevents URL manipulation
# ------------------------------------------------

def validate_slug(slug: str):

    if not isinstance(slug, str):
        raise ValueError("Slug must be a string")

    # Only allow letters, numbers and hyphen
    if not re.fullmatch(r"[a-zA-Z0-9\-]+", slug):
        raise ValueError("Invalid slug format")

    return True


# ------------------------------------------------
# Integrity verification (SHA-256)
# ------------------------------------------------

def verify_integrity(file_path: str, expected_hash: str):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)

    if sha256.hexdigest() != expected_hash:
        raise RuntimeError("File integrity verification failed")

    logger.info("Integrity check passed")


# ------------------------------------------------
# Core scraping function (your original logic)
# ------------------------------------------------

def fetch_criticdb_score(slug: str):

    # Input validation
    validate_slug(slug)

    url = f"https://criticdb.com/games/{slug}"

    parsed = urlparse(url)

    # Domain allowlist check
    if parsed.netloc != ALLOWED_DOMAIN:
        raise RuntimeError("Blocked request to unauthorized domain")

    try:
        res = requests.get(
            url,
            headers=HEADERS,
            timeout=15
        )

        res.raise_for_status()

    except requests.RequestException as e:
        logger.error("Request failed")
        raise RuntimeError("Failed to fetch page") from e

    soup = BeautifulSoup(res.text, "html.parser")

    for span in soup.select("span.font-bold"):

        text = span.get_text(strip=True)

        if re.fullmatch(r"\d{1,3}", text):

            val = int(text)

            if 0 <= val <= 100:
                return float(val)

    return None
