"""
Cyber Security Toolkit - Capstone Project
Student : Maanav Yadav (Roll No. 2601830010)
College : K.R. Mangalam University

Educational, defensive tools only. Uses the Python standard library (no installs).
Use only on your own files, passwords and sample data.

Tools:
  1. Password strength checker
  2. Secure password generator
  3. File integrity checker (SHA-256 hashing)
  4. Suspicious URL checker (phishing warning signs)
  5. Failed-login log analyser (brute-force detection)
"""

import hashlib
import re
import secrets
import string
from collections import Counter
from urllib.parse import urlparse


# ---------------------------------------------------------------- 1. Password checker
def check_password(pw):
    score, tips = 0, []
    if len(pw) >= 12:
        score += 1
    else:
        tips.append("Use at least 12 characters.")
    if re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw):
        score += 1
    else:
        tips.append("Mix uppercase and lowercase letters.")
    if re.search(r"\d", pw):
        score += 1
    else:
        tips.append("Add at least one digit.")
    if re.search(r"[^A-Za-z0-9]", pw):
        score += 1
    else:
        tips.append("Add at least one special character.")
    common = ["password", "123456", "qwerty", "admin", "india", "welcome"]
    if any(c in pw.lower() for c in common):
        score -= 1
        tips.append("Avoid common words and patterns.")
    label = {4: "Strong", 3: "Good", 2: "Weak"}.get(score, "Very weak")
    return label, tips


# ---------------------------------------------------------------- 2. Password generator
def generate_password(length=16):
    """Uses the 'secrets' module, which is meant for security (not 'random')."""
    length = max(length, 12)
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if check_password(pw)[0] == "Strong":
            return pw


# ---------------------------------------------------------------- 3. File integrity
def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def verify_file(path, expected_hash):
    """Integrity: if even one bit of the file changes, the hash changes."""
    actual = sha256_of_file(path)
    return actual == expected_hash.strip().lower(), actual


# ---------------------------------------------------------------- 4. URL checker
SUSPICIOUS_WORDS = ["login", "verify", "update", "kyc", "secure", "account", "bank", "otp"]
RISKY_TLDS = [".xyz", ".top", ".click", ".gq", ".tk", ".work"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"]


def check_url(url):
    warnings = []
    parsed = urlparse(url if "//" in url else "http://" + url)
    host = (parsed.hostname or "").lower()

    if parsed.scheme != "https":
        warnings.append("Not using HTTPS.")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        warnings.append("Uses a raw IP address instead of a domain name.")
    if "@" in url:
        warnings.append("Contains '@', which can hide the real destination.")
    if host.count(".") >= 4:
        warnings.append("Too many subdomains.")
    if host.count("-") >= 2:
        warnings.append("Many hyphens in the domain (common in fake sites).")
    if any(host.endswith(t) for t in RISKY_TLDS):
        warnings.append("Domain ending is often abused in scams.")
    if any(s in host for s in SHORTENERS):
        warnings.append("Shortened link: the real destination is hidden.")
    hits = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if hits:
        warnings.append("Contains words used in phishing: " + ", ".join(hits) + ".")
    if len(url) > 75:
        warnings.append("Unusually long URL.")

    risk = "LOW" if len(warnings) <= 1 else "MEDIUM" if len(warnings) <= 3 else "HIGH"
    return risk, warnings


# ---------------------------------------------------------------- 5. Log analyser
SAMPLE_LOG = """\
2026-12-01 10:01:11 LOGIN FAILED user=admin ip=203.0.113.7
2026-12-01 10:01:13 LOGIN FAILED user=admin ip=203.0.113.7
2026-12-01 10:01:15 LOGIN FAILED user=root ip=203.0.113.7
2026-12-01 10:01:17 LOGIN FAILED user=admin ip=203.0.113.7
2026-12-01 10:01:19 LOGIN FAILED user=test ip=203.0.113.7
2026-12-01 10:02:02 LOGIN SUCCESS user=maanav ip=198.51.100.20
2026-12-01 10:03:40 LOGIN FAILED user=maanav ip=198.51.100.20
2026-12-01 10:05:10 LOGIN FAILED user=admin ip=192.0.2.55
"""


def analyse_log(text, threshold=3):
    """Flags IP addresses with many failed logins (possible brute-force attack)."""
    failures = Counter(re.findall(r"LOGIN FAILED .*?ip=(\S+)", text))
    return {ip: n for ip, n in failures.items() if n >= threshold}, failures


# ---------------------------------------------------------------- Menu
def main():
    menu = """
=== Cyber Security Toolkit ===
1. Check password strength
2. Generate a strong password
3. File integrity (SHA-256)
4. Check a URL for phishing signs
5. Analyse sample login log
0. Exit
"""
    while True:
        print(menu)
        choice = input("Choose: ").strip()
        if choice == "1":
            label, tips = check_password(input("Test password: "))
            print("Strength:", label)
            for t in tips:
                print(" -", t)
        elif choice == "2":
            try:
                n = int(input("Length (12+): "))
            except ValueError:
                n = 16
            print("Generated:", generate_password(n))
        elif choice == "3":
            path = input("File path: ").strip()
            try:
                print("SHA-256:", sha256_of_file(path))
                known = input("Paste a known hash to compare (or press Enter): ")
                if known:
                    ok, _ = verify_file(path, known)
                    print("File is unchanged." if ok else "WARNING: hash does not match!")
            except OSError as e:
                print("Could not read file:", e)
        elif choice == "4":
            risk, warns = check_url(input("URL: ").strip())
            print("Risk level:", risk)
            for w in warns:
                print(" -", w)
        elif choice == "5":
            flagged, counts = analyse_log(SAMPLE_LOG)
            print("Failed logins per IP:", dict(counts))
            for ip, n in flagged.items():
                print(f"ALERT: {ip} had {n} failed logins - possible brute-force attack.")
        elif choice == "0":
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()