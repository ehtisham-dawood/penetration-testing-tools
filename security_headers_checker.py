#!/usr/bin/env python3
"""
Security Headers Checker

Checks a URL you own or are authorised to test for common defensive
HTTP security headers and reports missing or weak values.

Usage:
    python3 security_headers_checker.py https://example.com
    python3 security_headers_checker.py example.com --json

Authorised use only: only test systems you own or have explicit
written permission to assess.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

RECOMMENDED = {
    "Strict-Transport-Security": "Enforces HTTPS; e.g. max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "Mitigates XSS/data injection; define a restrictive policy",
    "X-Content-Type-Options": "Should be 'nosniff'",
    "X-Frame-Options": "Should be DENY or SAMEORIGIN (or use CSP frame-ancestors)",
    "Referrer-Policy": "e.g. strict-origin-when-cross-origin or no-referrer",
    "Permissions-Policy": "Restrict powerful browser features you do not need",
    "Cross-Origin-Opener-Policy": "e.g. same-origin",
    "Cross-Origin-Resource-Policy": "e.g. same-origin or same-site",
}
LEAKY = ["Server", "X-Powered-By", "X-AspNet-Version"]


def normalise(url):
    return url if "://" in url else "https://" + url


def check(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "security-headers-checker/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers, status, final = dict(resp.headers), resp.status, resp.geturl()
    except urllib.error.HTTPError as exc:
        headers, status, final = dict(exc.headers or {}), exc.code, url
    lower = {k.lower(): v for k, v in headers.items()}
    present, missing, notes = {}, [], []
    for name, advice in RECOMMENDED.items():
        value = lower.get(name.lower())
        if value:
            present[name] = value
        else:
            missing.append({"header": name, "recommendation": advice})
    if "x-content-type-options" in lower and lower["x-content-type-options"].lower() != "nosniff":
        notes.append("X-Content-Type-Options is present but is not 'nosniff'.")
    if "strict-transport-security" in lower and "max-age=" in lower["strict-transport-security"]:
        try:
            age = int(lower["strict-transport-security"].split("max-age=")[1].split(";")[0])
            if age < 15552000:
                notes.append("HSTS max-age is under 180 days; consider 31536000.")
        except (ValueError, IndexError):
            pass
    disclosed = {h: lower[h.lower()] for h in LEAKY if h.lower() in lower}
    if disclosed:
        notes.append("Information-disclosure headers present; consider removing them.")
    score = round(100 * len(present) / len(RECOMMENDED))
    return {"url": final, "status": status, "score_percent": score, "present": present, "missing": missing, "disclosed": disclosed, "notes": notes}


def main():
    parser = argparse.ArgumentParser(description="Check defensive HTTP security headers (authorised use only).")
    parser.add_argument("url", help="URL or hostname you own / are authorised to test")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()
    try:
        result = check(normalise(args.url), args.timeout)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"URL: {result['url']}  Status: {result['status']}  Score: {result['score_percent']}%")
        print("\nPresent:")
        for k, v in result["present"].items():
            print(f"  [+] {k}: {v}")
        print("\nMissing:")
        for item in result["missing"]:
            print(f"  [-] {item['header']} - {item['recommendation']}")
        for note in result["notes"]:
            print(f"  [!] {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
