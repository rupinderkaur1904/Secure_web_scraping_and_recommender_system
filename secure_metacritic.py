"""
Secure Metacritic Scraper
Security Hardened Version

Security protections:
- Input validation
- Domain allowlist
- Request timeout
- Output validation
- No hardcoded secrets
- Logging without leaking sensitive data
- Prevention of unsafe execution
- Integrity verification capability
"""

import os
import logging
import hashlib
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup


# ------------------------------------------------
# Secure Logging
# ------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger(__name__)


# ------------------------------------------------
# Allowed Domains (Prevents data exfiltration)
# ------------------------------------------------

ALLOWED_DOMAINS = {
    "www.metacritic.com",
    "metacritic.com"
}


# ------------------------------------------------
# Secure Headers
# ------------------------------------------------

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; SecureScraper/1.0)"
}


# ------------------------------------------------
# Input Validation
# ------------------------------------------------

def validate_url(url: str):

    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid URL scheme")

    if parsed.netloc not in ALLOWED_DOMAINS:
        raise ValueError("Domain not allowed")

    return True


# ------------------------------------------------
# File Integrity Verification (SHA-256)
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
# Core Scraper (Your Original Logic)
# ------------------------------------------------

def fetch_metacritic_score(url: str):

    # Input validation
    validate_url(url)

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

    score_div = soup.select_one(
        'div[aria-label^="Metascore"] span'
    )

    if score_div and score_div.text.isdigit():
        score = float(score_div.text)

        # Output validation
        if 0 <= score <= 100:
            return score

    return None
