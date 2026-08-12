# subscout

Passive subdomain discovery — no API keys, no fingerprinting.

Pulls candidate names from free certificate-transparency / passive-DNS
sources, deduplicates and validates them, resolves them, flags live hosts,
and detects wildcard DNS. Writes a clean JSON report.

## Features

- **4 keyless sources:** crt.sh, HackerTarget, Anubis, AlienVault OTX
- Runs sources in parallel; per-source counts shown
- Dedup + strict validation (rejects wildcards, apex, squatted look-alikes)
- DNS resolution with live/dead marking
- **Wildcard DNS detection** — flags noisy environments so you don't chase ghosts
- Plain report or `--json` output
- Only `requests` needed — no API keys anywhere

## Usage

```sh
# discover + resolve
python3 subscout.py example.com

# names only, no resolution
python3 subscout.py example.com --no-resolve

# pick sources
python3 subscout.py example.com -s crtsh,otx

# JSON report
python3 subscout.py example.com --json
```

## Example output

```
[*] Source results: hackertarget=51, anubis=0, otx=0, crtsh=0
[!] WILDCARD DNS detected — any subdomain resolves; results may be noisy.
[*] Resolving 50 unique names...
[+] 50 alive hosts

  subscout — 50 unique subdomains
  --------------------------------------------------------
    [140.82.112.18] visualstudio.github.com
    [185.199.108.153] vscode-auth.github.com
    [  dead ] workspaces-dev.github.com
    [140.82.121.3] www.github.com
```

## Requirements

Python 3.8+ and `requests`:

```sh
pip install requests
```

## Tests

```sh
python3 -m unittest test_subscout -v
```

## Roadmap

- [ ] More sources (RapidDNS, SecurityTrails REST-free endpoints)
- [ ] Optional active port check on top-N live hosts (ties into autorecon-lite)
- [ ] Export CSV alongside JSON
- [ ] Diff two runs to spot new subdomains over time

## Legal

Passive only — reads public records about a domain. Use it on systems you own
or are authorized to test, and remember the tool reports what's *public*; it
doesn't touch the target.
