# Penetration Testing Helper Tools

Free, dependency-free Python helper tools by **Ehtisham Dawood**, Penetration Tester (Islamabad, Pakistan), for **defensive security and authorised penetration testing**. Each tool uses only the Python 3 standard library — no installation required.

> ⚠️ **Authorised use only:** Use these tools only on systems, domains, apps and devices you own or have explicit written permission to test. Unauthorised scanning or testing may be illegal. You are responsible for ensuring your use is lawful and within scope.

## Requirements

- Python 3.8 or newer
- No third-party packages
- Optional: `adb` (Android platform-tools) for the mobile checker's device checks

## Tools

### 1. Security Headers Checker — `security_headers_checker.py`

Checks a URL for common defensive HTTP security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, CORP), flags information-disclosure headers, and gives a score with recommendations.

```bash
python3 security_headers_checker.py https://example.com
python3 security_headers_checker.py example.com --json
```

### 2. Subdomain Wordlist Enumerator — `subdomain_enumerator.py`

Discovers subdomains of a domain you own or are authorised to test by resolving candidate names from a built-in or custom wordlist via DNS. Includes wildcard-DNS detection/filtering to reduce false positives.

```bash
python3 subdomain_enumerator.py example.com
python3 subdomain_enumerator.py example.com -w wordlist.txt --workers 20
python3 subdomain_enumerator.py example.com --json > results.json
```

Keep request rates reasonable and stay within your authorised scope.

### 3. Password Strength Checker — `password_strength_checker.py`

Estimates password strength locally and offline (the password is never sent anywhere or printed) using length, character variety, entropy, common-password and predictable-pattern checks, with improvement tips. Uses a hidden prompt so passwords stay out of shell history.

```bash
python3 password_strength_checker.py
python3 password_strength_checker.py --json
```

### 4. CVSS v3.1 Calculator — `cvss_calculator.py`

Calculates the CVSS v3.1 base score, severity rating, and impact/exploitability subscores from a vector string, or interactively. Useful for consistent risk rating in penetration-test reports.

```bash
python3 cvss_calculator.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
python3 cvss_calculator.py --json "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
python3 cvss_calculator.py   # interactive prompts
```

### 5. Mobile Pentest Checker — `mobile_pentest_checker.py`

One-run Android checks. Scans an APK (no decompiler needed) for hardcoded secrets — API keys, AWS keys, JWTs, passwords and Firebase keys/endpoints, with values masked in the output — plus root-detection, emulator-detection and SSL-pinning indicators. It then runs read-only adb device checks (Android version/model, build tags, debuggable/secure flags, SELinux mode, su binaries and root-management packages) when a device is connected. Indicators are leads for manual review, not proof: obfuscation or native code can hide a check, and a Firebase key/URL in an APK is normal — what matters is the Firebase security rules and API-key restrictions.

```bash
python3 mobile_pentest_checker.py app.apk
python3 mobile_pentest_checker.py app.apk --skip-adb
python3 mobile_pentest_checker.py --adb-only
python3 mobile_pentest_checker.py app.apk --json
```

Use only on apps and devices you own or have explicit written permission to test.

## Author

- **Ehtisham Dawood** — Penetration Tester, Islamabad, Pakistan
- GitHub: https://github.com/ehtisham-dawood
- LinkedIn: https://www.linkedin.com/in/ehtisham-dawood-b219761a3

## Disclaimer

These tools are provided for defensive, educational, and authorised-testing purposes only, without warranty. The author is not responsible for misuse. Always obtain explicit authorisation before testing any system you do not own.
