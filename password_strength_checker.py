#!/usr/bin/env python3
"""
Password Strength Checker (local, offline)

Estimates password strength from length, character variety, entropy,
common-password and predictable-pattern checks. Runs entirely locally;
the password is never sent anywhere. Prefer the interactive prompt so
the password does not appear in shell history.

Usage:
    python3 password_strength_checker.py          # hidden prompt
    python3 password_strength_checker.py --json   # hidden prompt, JSON output

Defensive use: check your own passwords / password-policy examples.
"""
import argparse
import getpass
import json
import math
import re
import string
import sys

COMMON = {"password", "123456", "123456789", "qwerty", "letmein", "admin", "welcome", "monkey", "dragon", "football", "iloveyou", "sunshine", "master", "shadow", "superman", "password1", "12345678", "abc123", "111111", "123123"}
SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def analyse(password):
    feedback = []
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(c.isspace() for c in password):
        pool += 1
    entropy = round(len(password) * math.log2(pool), 1) if pool and password else 0.0
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1
    classes = sum(bool(re.search(p, password)) for p in [r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"])
    if classes >= 3:
        score += 1
    if entropy >= 60:
        score += 1
    lowered = password.lower()
    if lowered in COMMON or any(word in lowered for word in COMMON if len(word) >= 6):
        feedback.append("Contains a very common password/word; choose something unique.")
        score = min(score, 1)
    if any(seq in lowered or seq[::-1] in lowered for seq in SEQUENCES for seq in [seq[i:i+4] for i in range(len(seq) - 3)]):
        feedback.append("Contains a keyboard/alphabet/number sequence.")
        score = max(0, score - 1)
    if re.search(r"(.)\1{2,}", password):
        feedback.append("Contains repeated characters (aaa, 111, ...).")
        score = max(0, score - 1)
    if re.search(r"(19|20)\d{2}", password):
        feedback.append("Contains a year, which is easy to guess.")
    if len(password) < 12:
        feedback.append("Use at least 12 characters; 16+ or a passphrase is better.")
    if classes < 3:
        feedback.append("Mix upper/lower case, digits and symbols, or use a longer passphrase.")
    labels = ["Very weak", "Weak", "Fair", "Good", "Strong", "Very strong"]
    score = max(0, min(5, score))
    # Rough offline-cracking illustration at 10 billion guesses/second.
    guesses = 2 ** entropy if entropy else 0
    seconds = guesses / 2 / 1e10 if guesses else 0
    return {"length": len(password), "character_classes": classes, "entropy_bits": entropy, "score_out_of_5": score, "rating": labels[score], "approx_crack_years_at_1e10_per_sec": round(seconds / 31557600, 4), "feedback": feedback or ["No obvious weaknesses found. Keep it unique and enable MFA."]}


def main():
    parser = argparse.ArgumentParser(description="Check password strength locally (offline).")
    parser.add_argument("--json", action="store_true", help="Output JSON (password itself is never printed)")
    args = parser.parse_args()
    password = getpass.getpass("Enter password to check (input hidden): ")
    if not password:
        print("No password entered.", file=sys.stderr)
        return 2
    result = analyse(password)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Rating: {result['rating']} ({result['score_out_of_5']}/5)")
        print(f"Length: {result['length']}  Character classes: {result['character_classes']}  Entropy: ~{result['entropy_bits']} bits")
        for tip in result["feedback"]:
            print(f" - {tip}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
