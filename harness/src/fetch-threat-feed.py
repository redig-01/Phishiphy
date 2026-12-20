# Fetches public community phishing feeds offline and compiles a clean domain list
# Output: harness/data/threat-feed.txt (consumed by build-threat-bloom.py, gitignored)

import json
import os
import re
import urllib.request
from urllib.parse import urlparse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
HARNESS_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
ROOT_DIR = os.path.abspath(os.path.join(HARNESS_DIR, ".."))

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHING_ARMY_URL = "https://phishing.army/download/phishing_army_blocklist.txt"

SHARED_HOSTING_ROOTS = {
    "vercel.app", "pages.dev", "netlify.app", "web.app", "firebaseapp.com",
    "github.io", "weebly.com", "wixsite.com", "blogspot.com", "000webhostapp.com",
    "workers.dev", "azurewebsites.net", "herokuapp.com", "cloudfront.net",
    "amazonaws.com", "googleapis.com", "sites.google.com", "docs.google.com",
    "drive.google.com", "forms.gle", "sharepoint.com", "notion.site", "linktr.ee",
    "carrd.co", "start.page", "duckdns.org", "trycloudflare.com", "ngrok-free.app",
}

SAFE_SKIP_DOMAINS = {
    "example.com", "example.net", "example.org",
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com",
    "tebex.io", "53.com", "youtube.com", "youtu.be", "google.com",
    "github.com", "steampowered.com", "steamcommunity.com", "valvesoftware.com",
    "paypal.com", "paypalobjects.com", "apple.com", "amazon.com", "microsoft.com",
    "netflix.com", "spotify.com", "chase.com", "bankofamerica.com", "wellsfargo.com",
    "capitalone.com", "capitalone360.com", "americanexpress.com", "aexp.com", "usps.com", "fedex.com", "ups.com",
    "stripe.com", "shopify.com", "ebay.com", "linkedin.com", "docusign.com",
    "coinbase.com", "dropbox.com", "adobe.com", "discord.com", "discord.gg",
    "gstatic.com", "wellsfargomedia.com", "wellsfargoaccess.com", "usaa.com",
    "scotiabank.com", "absa.co.za", "nedbank.co.za", "capitaloneinvesting.com",
    "reddit.com", "wikipedia.org", "nytimes.com", "slack.com", "zoom.us",
    "monkey.org", "localhost",
}


def getRootDomain(hostname):
    parts = [p for p in (hostname or "").lower().rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in {"co", "com", "org", "gov", "ac", "net", "edu"} and len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def isIpHost(host):
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host))


def extractHostname(rawLine):
    cleaned = (rawLine or "").strip().lower()
    if not cleaned or cleaned.startswith("#"):
        return ""
    if "://" in cleaned:
        try:
            host = (urlparse(cleaned).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    else:
        host = cleaned.split("/")[0].split(":")[0].rstrip(".")
    if not host or "." not in host or " " in host or isIpHost(host):
        return ""
    return host


def collectSafeDomains():
    rulesPath = os.path.join(ROOT_DIR, "extension", "data", "rules.json")
    safe = set(SAFE_SKIP_DOMAINS)
    with open(rulesPath, "r", encoding="utf-8") as f:
        rules = json.load(f)
    for officialList in rules.get("protectedBrands", {}).values():
        for dom in officialList:
            safe.add(dom.lower())
    for dom in rules.get("espTrackers", []):
        safe.add(dom.lower())
    for dom in rules.get("shorteners", []):
        safe.add(dom.lower())
    return safe


def fetchLines(url, label):
    req = urllib.request.Request(url, headers={"User-Agent": "Phishiphy-OfflineFeedBuilder/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
            lines = text.splitlines()
            print(f"fetched {label}: {len(lines)} lines")
            return lines
    except Exception as exc:
        print(f"WARNING: failed to fetch {label}: {exc}")
        return []


def main():
    safeDomains = collectSafeDomains()
    domains = set()

    for label, url in [("openphish", OPENPHISH_URL), ("phishing_army", PHISHING_ARMY_URL)]:
        for line in fetchLines(url, label):
            host = extractHostname(line)
            if not host:
                continue
            root = getRootDomain(host)
            if host in safeDomains or root in safeDomains:
                continue
            # never put bare shared hosting roots in the feed (keep only specific phishing subdomains)
            if host in SHARED_HOSTING_ROOTS:
                continue
            domains.add(host)

    outPath = os.path.join(HARNESS_DIR, "data", "threat-feed.txt")
    os.makedirs(os.path.dirname(outPath), exist_ok=True)
    with open(outPath, "w", encoding="utf-8") as f:
        f.write("# Compiled offline from OpenPhish community feed + Phishing Army blocklist\n")
        for dom in sorted(domains):
            f.write(dom + "\n")

    print(f"threat feed saved: {outPath} (unique_domains={len(domains)})")


if __name__ == "__main__":
    main()
