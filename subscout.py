#!/usr/bin/env python3
"""
subscout — passive subdomain discovery, keyless.

Pulls candidate names from several free certificate-transparency / passive-DNS
sources, validates them, resolves them, flags live hosts, and detects wildcard
DNS. Write a clean JSON report. No API keys.

DISCLAIMER: passive only — reads public records about a domain. Use it for
recon on systems you own or are authorized to test.
"""

import argparse
import json
import random
import re
import socket
import string
import sys
import time

try:
    import requests
except ImportError:
    sys.exit("[-] Missing dependency: pip install requests")

UA = "subscout/0.1 (research; authorized use only)"
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


# ---------------------------------------------------------- data sources

def fetch_crtsh(domain, timeout=25):
    """Certificate transparency logs (no key)."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout)
        r.raise_for_status()
        return r.json()
    except Exception:
        return []


def fetch_hackertarget(domain, timeout=20):
    """Passive DNS via HackerTarget (rate-limited ~5/sec, no key)."""
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout)
        if r.status_code == 200 and "API count exceeded" not in r.text:
            for line in r.text.splitlines():
                parts = line.split(",")
                if len(parts) >= 2 and parts[0].endswith(domain):
                    yield parts[0].strip()
    except Exception:
        return


def fetch_anubis(domain, timeout=20):
    """Anubis passive DNS (no key)."""
    url = f"https://jldc.me/anubis/subdomains/{domain}"
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                for name in data:
                    yield name
    except Exception:
        return


def fetch_otx(domain, timeout=20):
    """AlienVault OTX passive DNS (no key)."""
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout)
        if r.status_code == 200:
            for entry in r.json().get("passive_dns", []):
                host = entry.get("hostname")
                if host:
                    yield host
    except Exception:
        return


SOURCES = {
    "crtsh": fetch_crtsh,
    "hackertarget": fetch_hackertarget,
    "anubis": fetch_anubis,
    "otx": fetch_otx,
}


# ------------------------------------------------------------- helpers

def valid_name(name, domain):
    name = name.strip().lstrip("*.").rstrip(".").lower()
    if not name.endswith("." + domain) and name != domain:
        return None
    if "*" in name or name == domain:
        return None
    if not DOMAIN_RE.match(name):
        return None
    return name


def resolve(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def wildcard_detected(domain):
    """A wildcard DNS record means ANY name resolves — flag it."""
    probe = "wc-" + "".join(random.choices(string.ascii_lowercase, k=8)) + "." + domain
    return resolve(probe) is not None


def collect(domain, sources, timeout=25):
    """Run sources in parallel, return (found:set, source_counts:dict)."""
    from concurrent.futures import ThreadPoolExecutor

    crtsh_entries = []
    if "crtsh" in sources:
        try:
            crtsh_entries = fetch_crtsh(domain, timeout)
        except Exception:
            crtsh_entries = []

    def run_gen(gen):
        return list(gen)

    gens = {}
    for name in sources:
        if name == "crtsh":
            continue
        gens[name] = SOURCES[name](domain, timeout)

    found = set()
    source_counts = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(run_gen, g): n for n, g in gens.items()}
        for fut, name in futures.items():
            try:
                names = fut.result()
            except Exception:
                names = []
            source_counts[name] = len(names)
            for raw in names:
                v = valid_name(raw, domain)
                if v:
                    found.add(v)

    for entry in crtsh_entries:
        raw = entry.get("name_value", "")
        for piece in raw.split("\n"):
            v = valid_name(piece, domain)
            if v:
                found.add(v)
    if "crtsh" in sources:
        source_counts["crtsh"] = len(crtsh_entries)

    return found, source_counts


def main():
    parser = argparse.ArgumentParser(
        prog="subscout",
        description="subscout — passive subdomain discovery, keyless.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("domain", help="target domain, e.g. example.com")
    parser.add_argument("-s", "--sources", default="crtsh,hackertarget,anubis,otx",
                        help="comma-separated sources")
    parser.add_argument("--no-resolve", action="store_true",
                        help="skip DNS resolution (report names only)")
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    parser.add_argument("-o", "--output", default="subscout-report.json",
                        help="output file for JSON report")
    parser.add_argument("-t", "--timeout", type=int, default=25,
                        help="per-source timeout in seconds")
    args = parser.parse_args()

    domain = args.domain.lower().strip()
    is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", domain))
    if is_ip:
        ptr = None
        try:
            ptr = socket.gethostbyaddr(domain)[0]
        except (socket.herror, socket.gaierror):
            pass
        print(f"[!] '{domain}' is an IP address, not a domain.")
        print(f"    subscout finds *subdomains*, which only exist for domain names.")
        if ptr:
            print(f"    PTR: {ptr} — consider scanning '{ptr}' instead.")
        else:
            print("    No PTR record found.")
        sys.exit(0)

    if not DOMAIN_RE.match(domain):
        sys.exit(f"[-] '{args.domain}' does not look like a domain.")
    sources = [s.strip() for s in args.sources.split(",") if s.strip() in SOURCES]
    if not sources:
        sys.exit("[-] No valid sources selected.")

    print(r"""
   _____       _       ____ ___  _   _ ___   _____ ____
  / ____|     | |     / ___/ _ \| | | |_ _| / /_   _|  _ \
  | (___  _   _| |__   \__ \ (_) | |_| || |  / /  | | | |_) |
   \___ \| | | | '_ \   __/ \__, |  _  || | / /   | | |  _ <
   ____) | |_| | |_) | |___/ /_/ | | | || |/ /    | | | |_) |
  |_____/ \__,_|_.__/ |_____/_____|_| |_|___/_/    |_| |____/
    """)

    print(f"[*] Target: {domain}")
    print(f"[*] Sources: {', '.join(sources)}")
    found, counts = collect(domain, sources, args.timeout)
    print("[+] Source results: " + ", ".join(f"{k}={v}" for k, v in counts.items()))

    wc = wildcard_detected(domain)
    if wc:
        print("[!] WILDCARD DNS detected — any subdomain resolves; results may be noisy.")

    if args.no_resolve:
        found_sorted = sorted(found)
        alive = {}
    else:
        found_sorted = sorted(found)
        print(f"[*] Resolving {len(found_sorted)} unique names...")
        alive = {}
        for name in found_sorted:
            ip = resolve(name)
            if ip:
                alive[name] = ip
        print(f"[+] {len(alive)} alive hosts")

    report = {
        "domain": domain,
        "source_counts": counts,
        "wildcard_dns": wc,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    if args.json:
        report["subdomains"] = [{"name": n, "ip": resolve(n) if not args.no_resolve else None}
                                for n in found_sorted]
        print(json.dumps(report, indent=2))
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report, f, indent=2)
            print(f"[*] Report saved to {args.output}")
        return

    print(f"\n  subscout — {len(found_sorted)} unique subdomains")
    print("  " + "-" * 56)
    for name in found_sorted:
        ip = alive.get(name) if not args.no_resolve else None
        status = f"[{ip}]" if ip else "[  dead ]"
        print(f"    {status} {name}")
    if args.output:
        report["subdomains"] = [{"name": n, "ip": alive.get(n)} for n in found_sorted]
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[*] Report saved to {args.output}")
    print("[*] Passive recon only — always confirm scope before touching anything.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[-] Interrupted.")
        sys.exit(130)
