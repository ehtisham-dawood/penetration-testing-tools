#!/usr/bin/env python3
"""
Subdomain Wordlist Enumerator (DNS resolution)

Helps asset owners discover subdomains of a domain they own or are
authorised to test, by resolving candidate names from a wordlist.
Includes wildcard-DNS detection to reduce false positives.

Usage:
    python3 subdomain_enumerator.py example.com
    python3 subdomain_enumerator.py example.com -w wordlist.txt --workers 20
    python3 subdomain_enumerator.py example.com --json > results.json

Authorised use only: only enumerate domains you own or have explicit
written permission to assess. Keep request rates reasonable.
"""
import argparse
import concurrent.futures
import json
import secrets
import socket
import sys

DEFAULT_WORDS = "www mail ftp smtp pop imap webmail api dev staging test admin portal vpn remote blog shop store support help docs status app m mobile secure login auth sso git jenkins ci internal intranet ns1 ns2 mx cdn static assets media files download upload backup db database sql mysql postgres redis elastic kibana grafana prometheus monitor analytics crm erp hr finance billing payments checkout account accounts user users dashboard panel console gateway proxy lb www2 beta alpha demo sandbox qa uat preprod prod production".split()


def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({info[4][0] for info in infos})
    except (socket.gaierror, UnicodeError):
        return []


def wildcard_ips(domain):
    probe = f"wildcard-check-{secrets.token_hex(6)}.{domain}"
    return set(resolve(probe))


def main():
    parser = argparse.ArgumentParser(description="Enumerate subdomains via DNS for an authorised domain.")
    parser.add_argument("domain", help="Domain you own / are authorised to test, e.g. example.com")
    parser.add_argument("-w", "--wordlist", help="File with one subdomain label per line")
    parser.add_argument("--workers", type=int, default=20, help="Concurrent DNS lookups (default 20)")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()
    domain = args.domain.strip().lower().removeprefix("https://").removeprefix("http://").strip("/.")
    if "." not in domain or " " in domain:
        print("Error: provide a valid domain such as example.com", file=sys.stderr)
        return 2
    if args.wordlist:
        with open(args.wordlist, encoding="utf-8", errors="ignore") as fh:
            words = [line.strip().lower() for line in fh if line.strip() and not line.startswith("#")]
    else:
        words = DEFAULT_WORDS
    words = sorted(set(words))
    wild = wildcard_ips(domain)
    if wild and not args.json:
        print(f"[!] Wildcard DNS detected ({', '.join(sorted(wild))}); filtering matches.", file=sys.stderr)
    candidates = [f"{w}.{domain}" for w in words]
    found = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for host, ips in zip(candidates, pool.map(resolve, candidates)):
            real = [ip for ip in ips if ip not in wild]
            if real:
                found[host] = real
    if args.json:
        print(json.dumps({"domain": domain, "wildcard_ips": sorted(wild), "found": found}, indent=2))
    else:
        for host in sorted(found):
            print(f"{host} -> {', '.join(found[host])}")
        print(f"\nFound {len(found)} subdomain(s) from {len(words)} candidates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
