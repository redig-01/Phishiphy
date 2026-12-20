# Builds a compact, 100% offline Bloom filter of known phishing domains
# Uses FNV-1a 32-bit + DJB2 32-bit double hashing matching extension/src/bloom.js byte-for-byte

import base64
import json
import math
import os
import re
from urllib.parse import urlparse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
HARNESS_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
ROOT_DIR = os.path.abspath(os.path.join(HARNESS_DIR, ".."))

URL_REGEX = re.compile(r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+)", re.I)

SAFE_SKIP_DOMAINS = {
    "example.com", "example.net", "example.org",
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com",
    "tebex.io", "53.com", "youtube.com", "youtu.be", "google.com",
    "github.com", "steampowered.com", "steamcommunity.com", "valvesoftware.com",
    "paypal.com", "apple.com", "amazon.com", "microsoft.com", "netflix.com",
    "spotify.com", "chase.com", "bankofamerica.com", "wellsfargo.com",
    "stripe.com", "shopify.com", "ebay.com", "linkedin.com", "docusign.com",
    "coinbase.com", "dropbox.com", "adobe.com", "discord.com", "discord.gg",
    "amazonaws.com", "googleapis.com", "gstatic.com", "paypalobjects.com",
    "wellsfargomedia.com", "wellsfargoaccess.com", "usaa.com", "scotiabank.com",
    "absa.co.za", "nedbank.co.za", "capitaloneinvesting.com",
    "capitalone.com", "capitalone360.com", "americanexpress.com", "aexp.com", "usps.com", "fedex.com", "ups.com",
    "reddit.com", "wikipedia.org", "nytimes.com", "slack.com", "zoom.us",
    "monkey.org", "localhost",
}

SHARED_HOSTING_ROOTS = {
    "vercel.app", "pages.dev", "netlify.app", "web.app", "firebaseapp.com",
    "github.io", "weebly.com", "wixsite.com", "blogspot.com", "000webhostapp.com",
    "workers.dev", "azurewebsites.net", "herokuapp.com", "cloudfront.net",
    "amazonaws.com", "googleapis.com", "sites.google.com", "docs.google.com",
    "drive.google.com", "forms.gle", "sharepoint.com", "notion.site", "linktr.ee",
    "carrd.co", "start.page", "duckdns.org", "trycloudflare.com", "ngrok-free.app",
}

AUDIT_SAFE_DOMAINS = [
    "google.com", "youtube.com", "youtu.be", "gmail.com", "outlook.com", "yahoo.com",
    "tebex.io", "53.com", "paypal.com", "paypalobjects.com", "steampowered.com",
    "steamcommunity.com", "github.com", "amazon.com", "apple.com", "icloud.com",
    "microsoft.com", "live.com", "office.com", "stripe.com", "netflix.com",
    "spotify.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "capitalone.com", "capitalone360.com",
    "americanexpress.com", "usps.com", "fedex.com", "ups.com", "ebay.com",
    "linkedin.com", "docusign.com", "coinbase.com", "dropbox.com", "adobe.com",
    "shopify.com", "discord.com", "vercel.app", "pages.dev", "netlify.app",
    "reddit.com", "wikipedia.org", "nytimes.com", "slack.com", "zoom.us",
    "awstrack.me", "sendgrid.net", "mailgun.org", "list-manage.com",
]


def fnv1a32(text):
    h = 0x811C9DC5
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def djb2_32(text):
    h = 5381
    for byte in text.encode("utf-8"):
        h = (h * 33 + byte) & 0xFFFFFFFF
    return h


def getRootDomain(hostname):
    parts = [p for p in (hostname or "").lower().rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in {"co", "com", "org", "gov", "ac", "net", "edu"} and len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def buildBloomFilter(domains, falsePositiveRate=0.0001):
    unique = sorted({d.strip().lower().rstrip(".") for d in domains if d and "." in d})
    count = max(len(unique), 1)
    # optimal size & hash count for target false-positive rate
    numBits = int(math.ceil(-count * math.log(falsePositiveRate) / (math.log(2) ** 2)))
    numBits = max(numBits, 1024)
    # round up to whole bytes
    numBytes = int(math.ceil(numBits / 8))
    numBits = numBytes * 8
    numHashes = max(1, min(14, int(round((numBits / count) * math.log(2)))))

    bits = bytearray(numBytes)
    for domain in unique:
        h1 = fnv1a32(domain)
        h2 = djb2_32(domain) or 1
        for i in range(numHashes):
            bitIdx = ((h1 + i * h2) & 0xFFFFFFFF) % numBits
            bits[bitIdx >> 3] |= (1 << (bitIdx & 7))

    return {
        "version": 1,
        "numBits": numBits,
        "numHashes": numHashes,
        "domainCount": len(unique),
        "bitsetBase64": base64.b64encode(bytes(bits)).decode("ascii"),
    }


def collectProtectedDomains(rules):
    safe = set(SAFE_SKIP_DOMAINS)
    for officialList in rules.get("protectedBrands", {}).values():
        for dom in officialList:
            safe.add(dom.lower())
    for dom in rules.get("espTrackers", []):
        safe.add(dom.lower())
    for dom in rules.get("shorteners", []):
        safe.add(dom.lower())
    return safe


def isSafeOrSubdomain(host, safeDomains):
    root = getRootDomain(host)
    return host in safeDomains or root in safeDomains


def isIpHost(host):
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host))


def extractHostname(rawUrl):
    candidate = (rawUrl or "").strip().rstrip(".,;:!?)\"]'")
    if not candidate:
        return ""
    if not re.match(r"^https?://", candidate, re.I):
        candidate = "http://" + candidate
    try:
        return (urlparse(candidate).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def isBrandSpoofHost(host, protectedBrands, safeDomains):
    if not host or "." not in host or isIpHost(host) or isSafeOrSubdomain(host, safeDomains):
        return False
    root = getRootDomain(host)
    for brand, officialDomains in protectedBrands.items():
        if len(brand) < 4 or brand not in host:
            continue
        officialSet = {d.lower() for d in officialDomains}
        if root in officialSet or any(host == dom or host.endswith("." + dom) for dom in officialSet):
            continue
        return True
    return False


def buildThreatBloom():
    rulesPath = os.path.join(ROOT_DIR, "extension", "data", "rules.json")
    outPath = os.path.join(ROOT_DIR, "extension", "data", "threat-bloom.json")

    with open(rulesPath, "r", encoding="utf-8") as f:
        rules = json.load(f)

    protectedBrands = rules.get("protectedBrands", {})
    safeDomains = collectProtectedDomains(rules)
    badDomains = set()

    # 1. Explicit blacklist entries from rules.json
    for entry in rules.get("blacklist", []):
        cleaned = entry.strip().lower().rstrip(".")
        if cleaned:
            badDomains.add(cleaned)

    # 2. Strict brand-spoofing hosts from raw Nazario phishing emails (never raw disclaimer links)
    nazarioPath = os.path.join(ROOT_DIR, "data-sets", "tools", "raw", "nazario_raw.json")
    nazarioAdded = set()
    if os.path.exists(nazarioPath):
        with open(nazarioPath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get("phish_label") != 1:
                    continue
                urls = []
                if row.get("url_raw"):
                    urls.append(row["url_raw"])
                rawContent = row.get("email_content") or ""
                if rawContent:
                    try:
                        parsedContent = json.loads(rawContent)
                        body = parsedContent.get("body") or ""
                        urls.extend(URL_REGEX.findall(body))
                    except (json.JSONDecodeError, TypeError):
                        pass
                for rawUrl in urls:
                    host = extractHostname(rawUrl)
                    if isBrandSpoofHost(host, protectedBrands, safeDomains):
                        badDomains.add(host)
                        nazarioAdded.add(host)

    # 3. Optional offline domain feed (one domain per line, ignoring # comments, safe hosts, and bare shared-host roots)
    feedPath = os.path.join(HARNESS_DIR, "data", "threat-feed.txt")
    feedAdded = 0
    if os.path.exists(feedPath):
        with open(feedPath, "r", encoding="utf-8") as f:
            for line in f:
                cleaned = line.strip().lower().rstrip(".")
                if not cleaned or cleaned.startswith("#") or "." not in cleaned:
                    continue
                if isIpHost(cleaned) or cleaned in SHARED_HOSTING_ROOTS or isSafeOrSubdomain(cleaned, safeDomains):
                    continue
                if cleaned not in badDomains:
                    badDomains.add(cleaned)
                    feedAdded += 1

    bloomData = buildBloomFilter(badDomains, falsePositiveRate=0.0001)

    # Post-build audit: verify zero collisions against well-known legitimate domains
    rawBits = base64.b64decode(bloomData["bitsetBase64"])

    def contains(domain):
        h1 = fnv1a32(domain)
        h2 = djb2_32(domain) or 1
        for i in range(bloomData["numHashes"]):
            bitIdx = ((h1 + i * h2) & 0xFFFFFFFF) % bloomData["numBits"]
            if (rawBits[bitIdx >> 3] & (1 << (bitIdx & 7))) == 0:
                return False
        return True

    collisions = [dom for dom in AUDIT_SAFE_DOMAINS if contains(dom)]
    if collisions:
        raise RuntimeError(f"Threat Bloom filter collided with safe domains: {collisions}")

    os.makedirs(os.path.dirname(outPath), exist_ok=True)
    with open(outPath, "w", encoding="utf-8") as f:
        json.dump(bloomData, f, indent=2)

    sizeBytes = os.path.getsize(outPath)
    print(
        f"threat bloom saved: {outPath} "
        f"(domains={bloomData['domainCount']}, nazario_spoofs={len(nazarioAdded)}, "
        f"feed_added={feedAdded}, bits={bloomData['numBits']}, "
        f"hashes={bloomData['numHashes']}, safe_collisions=0, size={sizeBytes} bytes)"
    )
    if nazarioAdded:
        print("nazario brand-spoof hosts:", sorted(nazarioAdded))


if __name__ == "__main__":
    buildThreatBloom()
