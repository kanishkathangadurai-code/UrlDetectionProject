"""
Phishing URL Detector
=====================
A beginner-friendly cybersecurity mini project.
Rule-based phishing detection — no ML, pure Python!

How to run:
    python phishing_url_detector.py

Requirements:
    pip install colorama
"""

import re
import urllib.parse
from colorama import Fore, Style, init

init(autoreset=True)

# ─── Suspicious keywords commonly found in phishing URLs ───────────────────
PHISHING_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "confirm", "password", "paypal", "amazon", "netflix",
    "apple", "support", "alert", "free", "winner", "lucky", "click"
]

# ─── Known legitimate TLDs that phishers rarely use for main domain ─────────
SUSPICIOUS_TLDS = [".xyz", ".top", ".club", ".online", ".site", ".tk", ".ml", ".ga"]


def extract_features(url: str) -> dict:
    """Extract features from URL for analysis."""
    features = {}

    # Ensure URL has a scheme for parsing
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc.lower()
    full_url = url.lower()

    # 1. Uses HTTPS?
    features["has_https"] = parsed.scheme == "https"

    # 2. IP address used instead of domain name?
    ip_pattern = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
    features["uses_ip"] = bool(ip_pattern.match(domain.split(":")[0]))

    # 3. URL length (phishing URLs tend to be very long)
    features["url_length"] = len(url)
    features["long_url"] = len(url) > 75

    # 4. Count of special characters (@ . - _ ~)
    features["special_char_count"] = sum(url.count(c) for c in ["@", "-", "_", "~", "%"])
    features["too_many_specials"] = features["special_char_count"] > 5

    # 5. Number of dots in domain (subdomain abuse)
    features["dot_count"] = domain.count(".")
    features["too_many_dots"] = domain.count(".") > 3

    # 6. Has '@' symbol (redirects browser to part after @)
    features["has_at_symbol"] = "@" in url

    # 7. Has double slash redirect (//)
    features["has_redirect"] = "//" in parsed.path

    # 8. Suspicious TLD
    features["suspicious_tld"] = any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)

    # 9. Phishing keywords in URL
    found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in full_url]
    features["phishing_keywords"] = found_keywords
    features["has_phishing_keywords"] = len(found_keywords) > 0

    # 10. Subdomain count
    parts = domain.split(".")
    features["subdomain_count"] = max(0, len(parts) - 2)
    features["too_many_subdomains"] = features["subdomain_count"] > 2

    return features


def calculate_risk_score(features: dict) -> tuple[int, list]:
    """Calculate a risk score and collect red flags."""
    score = 0
    red_flags = []

    if not features["has_https"]:
        score += 20
        red_flags.append("No HTTPS — connection is not encrypted")

    if features["uses_ip"]:
        score += 30
        red_flags.append("IP address used instead of domain name")

    if features["long_url"]:
        score += 10
        red_flags.append(f"URL is very long ({features['url_length']} chars)")

    if features["too_many_specials"]:
        score += 15
        red_flags.append(f"Too many special characters ({features['special_char_count']} found)")

    if features["too_many_dots"]:
        score += 10
        red_flags.append(f"Suspicious number of dots in domain ({features['dot_count']} dots)")

    if features["has_at_symbol"]:
        score += 25
        red_flags.append("'@' symbol found — browser ignores everything before it!")

    if features["has_redirect"]:
        score += 15
        red_flags.append("Double slash redirect detected in URL path")

    if features["suspicious_tld"]:
        score += 20
        red_flags.append("Suspicious top-level domain (TLD) used")

    if features["has_phishing_keywords"]:
        kws = ", ".join(features["phishing_keywords"])
        score += 15
        red_flags.append(f"Phishing keywords found: {kws}")

    if features["too_many_subdomains"]:
        score += 10
        red_flags.append(f"Too many subdomains ({features['subdomain_count']} levels deep)")

    return min(score, 100), red_flags


def classify(score: int) -> tuple[str, str]:
    """Return verdict and color based on score."""
    if score >= 60:
        return "DANGEROUS — Likely Phishing!", Fore.RED
    elif score >= 30:
        return "SUSPICIOUS — Proceed with caution", Fore.YELLOW
    else:
        return "SAFE — Looks legitimate", Fore.GREEN


def print_banner():
    print(Fore.CYAN + """
╔══════════════════════════════════════════╗
║       Phishing URL Detector v1.0         ║
║     Cybersecurity Mini Project           ║
╚══════════════════════════════════════════╝
""" + Style.RESET_ALL)


def print_result(url: str, score: int, verdict: str, color: str, red_flags: list):
    print(f"\n{'─'*50}")
    print(f"URL     : {url}")
    print(f"Score   : {color}{score}/100{Style.RESET_ALL}")
    print(f"Verdict : {color}{verdict}{Style.RESET_ALL}")

    if red_flags:
        print(f"\n{Fore.YELLOW}Red flags detected:{Style.RESET_ALL}")
        for flag in red_flags:
            print(f"  ⚠  {flag}")
    else:
        print(f"\n{Fore.GREEN}  ✔  No red flags detected!{Style.RESET_ALL}")
    print(f"{'─'*50}\n")


def analyze_url(url: str):
    """Main function to analyze a single URL."""
    features = extract_features(url)
    score, red_flags = calculate_risk_score(features)
    verdict, color = classify(score)
    print_result(url, score, verdict, color, red_flags)


def main():
    print_banner()

    # Demo URLs to test automatically
    demo_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login/verify-account",
        "http://paypal-secure-login.xyz/confirm-password@phish.com",
        "https://amazon-account-update.free-winner.tk/verify",
        "https://github.com/user/repo",
    ]

    print(Fore.CYAN + "Running demo analysis on sample URLs...\n" + Style.RESET_ALL)
    for url in demo_urls:
        analyze_url(url)

    # Interactive mode
    print(Fore.CYAN + "\n" + "="*50)
    print("  Interactive Mode — Enter your own URLs")
    print("  Type 'quit' to exit")
    print("="*50 + "\n" + Style.RESET_ALL)

    while True:
        url = input("Enter URL to check: ").strip()
        if url.lower() in ("quit", "exit", "q"):
            print(Fore.CYAN + "\nStay safe online! Bye 👋\n" + Style.RESET_ALL)
            break
        if not url:
            continue
        analyze_url(url)


if __name__ == "__main__":
    main()
