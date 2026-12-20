import { bloomHas } from "./bloom.js";

const URL_PATTERN = /(?:https?:\/\/[^\s<>"']+|www\.[^\s<>"']+)/gi;
const BARE_DOMAIN_PATTERN = /\b(?:[a-z0-9-]+\.)+(?:[a-z]{2,12})\b/gi;
const EMAIL_PATTERN = /\b[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})\b/i;
const MULTI_PART_SLDS = new Set(["co", "com", "org", "gov", "ac", "net", "edu"]);
const IGNORED_FILE_TLDS = new Set([
    "pdf", "png", "jpg", "jpeg", "gif", "svg", "webp",
    "html", "htm", "css", "js", "mjs", "json", "xml",
    "txt", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "zip", "rar", "exe", "scr", "bat", "cmd", "vbs", "ps1",
    "mp3", "mp4", "mov", "avi", "wav",
]);
const FREE_WEBMAIL_DOMAINS = new Set([
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "aol.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
]);
const SHORT_BRAND_PREFIXES = ["my", "get", "go", "login", "secure", "verify", "auth", "app", "web", "info"];
const SHORT_BRAND_SUFFIXES = ["id", "pay", "bank", "app", "login", "secure", "support", "help", "card", "mail", "account", "online", "verify", "portal"];
const FUZZY_ENGLISH_EXCLUSIONS = new Set(["stream", "apply", "phase", "above", "strike", "stride", "strife", "strip", "goggle", "amazonas", "stellar", "steams"]);
const NEUTRAL_CONTENT_HOSTS = new Set(["google.com", "youtube.com", "github.com", "wikipedia.org", "reddit.com", "linkedin.com", "medium.com", "stackoverflow.com", "microsoft.com", "apple.com", "mozilla.org"]);
const SECURITY_SUBDOMAIN_WORDS = new Set(["secure", "login", "verify", "account", "update", "signin", "auth", "support", "billing", "service"]);
const BODY_SKIP_EXTENSIONS = new Set([".com"]); // avoid matching normal .com domains inside prose
const PATH_AUTH_REGEX = /\b(login|signin|sign-in|verify|account|webscr|auth|update|password|confirm|security|billing)\b/i;
const HOSTING_CRED_REGEX = /\b(login|signin|sign-in|verify|webscr|auth|password|confirm|wallet|billing)\b/i;
const WEBMAIL_ROLE_REGEX = /\b(it\s+helpdesk|help\s*desk|hr\s+payroll|payroll\s+department|billing\s+department|account\s+security|fraud\s+department|security\s+team|customer\s+support|tech\s+support|accounts\s+payable)\b/i;

function sameBrandGroup(domainA, domainB, protectedBrands) {
    if (!domainA || !domainB) return false;
    if (domainA === domainB) return true;
    for (const officialDomains of Object.values(protectedBrands || {})) {
        if (officialDomains.includes(domainA) && officialDomains.includes(domainB)) {
            return true;
        }
    }
    return false;
}

function isOfficialProtectedDomain(host, rootDomain, protectedBrands) {
    for (const officialDomains of Object.values(protectedBrands || {})) {
        if (officialDomains.includes(rootDomain) || officialDomains.includes(host)) {
            return true;
        }
    }
    return false;
}

function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizeConfusables(host) {
    return (host || "")
        .toLowerCase()
        .replace(/rn/g, "m")
        .replace(/vv/g, "w")
        .replace(/cl/g, "d")
        .replace(/0/g, "o")
        .replace(/1/g, "l")
        .replace(/3/g, "e")
        .replace(/5/g, "s");
}

function collapseRepeats(value) {
    return (value || "").replace(/(.)\1+/g, "$1");
}

// Compact exact Damerau-Levenshtein distance for single-typo brand impersonation checks
function damerauLevenshtein(a, b) {
    const lenA = a.length;
    const lenB = b.length;
    if (lenA === 0) return lenB;
    if (lenB === 0) return lenA;
    const dp = Array.from({ length: lenA + 1 }, () => new Array(lenB + 1).fill(0));
    for (let i = 0; i <= lenA; i += 1) dp[i][0] = i;
    for (let j = 0; j <= lenB; j += 1) dp[0][j] = j;
    for (let i = 1; i <= lenA; i += 1) {
        for (let j = 1; j <= lenB; j += 1) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            dp[i][j] = Math.min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost
            );
            if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
                dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
            }
        }
    }
    return dp[lenA][lenB];
}

function safeDecode(value) {
    try {
        return decodeURIComponent(value || "");
    } catch {
        return value || "";
    }
}

function isIpHost(hostname) {
    const cleanHost = (hostname || "").replace(/^\[|\]$/g, "");
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(cleanHost)) {
        const octets = cleanHost.split(".").map(Number);
        return octets.every(octet => octet >= 0 && octet <= 255);
    }
    return cleanHost.includes(":") && /^[0-9a-f:.]+$/i.test(cleanHost);
}

export function getRootDomain(hostname) {
    const parts = (hostname || "").toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    const secondLevel = parts[parts.length - 2];
    const tld = parts[parts.length - 1];
    if (MULTI_PART_SLDS.has(secondLevel) && tld.length === 2 && parts.length >= 3) {
        return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
}

function extractBareDomains(text) {
    const matches = (text || "").match(BARE_DOMAIN_PATTERN) || [];
    return matches.filter(candidate => {
        const lower = candidate.toLowerCase();
        const tld = lower.split(".").pop();
        return tld && !IGNORED_FILE_TLDS.has(tld);
    });
}

// Decodes known ESP / redirect wrappers (AWS SES awstrack.me, Google /url, Microsoft SafeLinks)
export function unwrapTrackingUrl(rawUrl, rules = {}) {
    const espTrackers = new Set((rules.espTrackers || []).map(domain => domain.toLowerCase()));
    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch {
        return { effectiveUrl: rawUrl, viaTracker: false, trackerRoot: "", opaqueTracker: false };
    }

    const host = parsed.hostname.toLowerCase();
    const root = getRootDomain(host);

    // 1. AWS SES click tracking: https://xxxx.r.us-east-1.awstrack.me/L0/https:%2F%2Ftebex.io%2Freceipt/1/...
    if (root === "awstrack.me" || host.endsWith(".awstrack.me")) {
        const sesMatch = parsed.pathname.match(/\/L0\/(https?(?::|%3A)(?:\/\/|%2F%2F)[^/]+)/i);
        if (sesMatch) {
            try {
                const decoded = decodeURIComponent(sesMatch[1]);
                if (/^https?:\/\//i.test(decoded)) {
                    return { effectiveUrl: decoded, viaTracker: true, trackerRoot: root, opaqueTracker: false };
                }
            } catch {
                // fall through to opaque tracker handling
            }
        }
        return { effectiveUrl: rawUrl, viaTracker: true, trackerRoot: root, opaqueTracker: true };
    }

    // 2. Microsoft SafeLinks: https://*.safelinks.protection.outlook.com/?url=...
    if (host.endsWith("safelinks.protection.outlook.com")) {
        const target = parsed.searchParams.get("url");
        if (target && /^https?:\/\//i.test(target)) {
            return { effectiveUrl: target, viaTracker: true, trackerRoot: "safelinks.protection.outlook.com", opaqueTracker: false };
        }
        return { effectiveUrl: rawUrl, viaTracker: true, trackerRoot: root, opaqueTracker: true };
    }

    // 3. Google redirect wrapper: https://www.google.com/url?q=... or ?url=...
    if ((root === "google.com" || root === "youtube.com") && (parsed.pathname === "/url" || parsed.pathname === "/redirect")) {
        const target = parsed.searchParams.get("q") || parsed.searchParams.get("url");
        if (target && /^https?:\/\//i.test(target)) {
            return { effectiveUrl: target, viaTracker: true, trackerRoot: root, opaqueTracker: false };
        }
    }

    // 4. Other known ESP tracking domains (often opaque encoded path tokens)
    if (espTrackers.has(root)) {
        const queryTarget = parsed.searchParams.get("url") || parsed.searchParams.get("redirect") || parsed.searchParams.get("u");
        if (queryTarget && /^https?:\/\//i.test(queryTarget)) {
            return { effectiveUrl: queryTarget, viaTracker: true, trackerRoot: root, opaqueTracker: false };
        }
        return { effectiveUrl: rawUrl, viaTracker: true, trackerRoot: root, opaqueTracker: true };
    }

    return { effectiveUrl: rawUrl, viaTracker: false, trackerRoot: "", opaqueTracker: false };
}

export function extractUrls(rawText, domLinks = []) {
    const found = new Set();
    const textMatches = (rawText || "").match(URL_PATTERN) || [];
    for (const rawMatch of textMatches) {
        let candidate = rawMatch.replace(/[.,;:!?)\]"']+$/, "");
        if (!/^https?:\/\//i.test(candidate)) {
            candidate = "http://" + candidate;
        }
        found.add(candidate);
    }
    for (const link of domLinks || []) {
        if (link && typeof link.href === "string" && /^https?:\/\//i.test(link.href)) {
            found.add(link.href.trim());
        }
    }
    return [...found];
}

function extractDomainFromEmail(emailAddress) {
    const match = (emailAddress || "").match(EMAIL_PATTERN);
    return match ? getRootDomain(match[1]) : "";
}

function hasMixedScript(text) {
    const hasLatin = /[a-z]/i.test(text);
    const hasNonLatin = /[\u0400-\u04FF\u0370-\u03FF]/.test(text);
    return hasLatin && hasNonLatin;
}

// Token-aware brand check with visual confusables, doubled-letter typosquatting, and edit-distance checks
export function checkBrandMatch(brand, hostname, rootDomain, officialDomains) {
    if (officialDomains.includes(rootDomain)) return false;
    const lowerBrand = brand.toLowerCase();
    const collapsedBrand = collapseRepeats(lowerBrand);
    const labels = (hostname || "").toLowerCase().split(".").filter(Boolean);
    // ignore the final TLD label when checking brand tokens
    const checkLabels = labels.length > 1 ? labels.slice(0, -1) : labels;

    for (const label of checkLabels) {
        const tokens = label.split(/[-_]+/).filter(Boolean);
        for (const rawToken of tokens) {
            const confusableToken = normalizeConfusables(rawToken);
            if (rawToken === lowerBrand || confusableToken === lowerBrand) {
                return true;
            }
            if (lowerBrand.length <= 5) {
                // short brand names only match clear compound impersonation tokens (e.g. chasebank, myapple, appleid)
                for (const prefix of SHORT_BRAND_PREFIXES) {
                    if (confusableToken === prefix + lowerBrand) return true;
                }
                for (const suffix of SHORT_BRAND_SUFFIXES) {
                    if (confusableToken === lowerBrand + suffix) return true;
                }
            } else if (confusableToken.startsWith(lowerBrand) || confusableToken.endsWith(lowerBrand)) {
                return true;
            }
            if (FUZZY_ENGLISH_EXCLUSIONS.has(rawToken)) {
                continue;
            }
            // doubled-letter typosquatting (e.g. chasse.com, tebexx.io)
            if (lowerBrand.length >= 5 && confusableToken !== lowerBrand && collapseRepeats(confusableToken) === collapsedBrand) {
                return true;
            }
            // single-edit/transposition typosquatting for 6+ character brands (e.g. paypel.com, micr0sft.com, googIe.com)
            if (lowerBrand.length >= 6 && Math.abs(confusableToken.length - lowerBrand.length) <= 1) {
                if (damerauLevenshtein(confusableToken, lowerBrand) <= 1) {
                    return true;
                }
            }
        }
    }
    return false;
}

export function checkRules(rawEmail, rules, emailMeta = {}, threatBloom = null) {
    const text = rawEmail || "";
    const lowerEmail = text.toLowerCase();
    const signals = [];
    const matchedUrls = [];
    const linkAlerts = [];
    let hardBlock = false;
    let hasDangerousAttachment = false;
    let structuralScore = 0;

    const blacklist = (rules.blacklist || []).map(domain => domain.toLowerCase());
    const espTrackers = new Set((rules.espTrackers || []).map(domain => domain.toLowerCase()));
    const shorteners = new Set((rules.shorteners || []).map(domain => domain.toLowerCase()));
    const suspiciousHosts = (rules.suspiciousHosts || []).map(suffix => suffix.toLowerCase());
    const freeHostingPlatforms = (rules.freeHostingPlatforms || []).map(suffix => suffix.toLowerCase());
    const sharedHostingRoots = new Set(freeHostingPlatforms.map(suffix => getRootDomain(suffix.replace(/^\./, ""))));
    const dangerousExtensions = (rules.dangerousExtensions || []).map(ext => ext.toLowerCase());
    const attachmentOnlyExtensions = (rules.attachmentOnlyExtensions || []).map(ext => ext.toLowerCase());
    const protectedBrands = rules.protectedBrands || {};
    const brandDisplayNames = rules.brandDisplayNames || {};

    const senderEmail = emailMeta.senderEmail || "";
    const senderName = emailMeta.senderName || "";
    const replyTo = emailMeta.replyTo || "";
    const viaDomain = (emailMeta.viaDomain || "").toLowerCase().replace(/\.$/, "");
    const domLinks = emailMeta.links || [];
    const attachments = emailMeta.attachments || [];
    const forms = emailMeta.forms || [];
    const dangerousSchemes = emailMeta.dangerousSchemes || [];
    const senderDomain = extractDomainFromEmail(senderEmail);
    const isFreeWebmail = Boolean(senderDomain && FREE_WEBMAIL_DOMAINS.has(senderDomain));

    function pushSignal(msg) {
        if (!signals.includes(msg)) signals.push(msg);
    }

    function recordLinkAlert(href, unwrappedHref, targetDomain, severity, reason) {
        if (!href) return;
        const existing = linkAlerts.find(alert => alert.href === href);
        if (existing) {
            if (severity === "hard") {
                existing.severity = "hard";
                existing.reason = reason;
            }
            return;
        }
        linkAlerts.push({ href, unwrappedHref, targetDomain, severity, reason });
    }

    function hitBloom(host, rootDomain) {
        if (!threatBloom) return false;
        if (bloomHas(threatBloom, host)) return true;
        // never match a shared hosting root (e.g. vercel.app) as a whole domain
        if (rootDomain && !sharedHostingRoots.has(rootDomain) && bloomHas(threatBloom, rootDomain)) {
            return true;
        }
        return false;
    }

    const urls = extractUrls(text, domLinks);
    let foundShortener = false;
    let foundSuspiciousHost = false;
    let foundBrandInPath = false;
    let foundHostingCredPath = false;
    let foundPrefilledEmail = false;
    let foundDeepSecSubdomain = false;

    for (const rawUrl of urls) {
        const unwrapped = unwrapTrackingUrl(rawUrl, rules);
        const targetUrl = unwrapped.effectiveUrl;

        let parsedUrl;
        try {
            parsedUrl = new URL(targetUrl);
        } catch {
            continue;
        }
        const host = parsedUrl.hostname.toLowerCase();
        if (!host) continue;
        const rootDomain = getRootDomain(host);

        // skip opaque known ESP wrapper host itself for TLD/mismatch checks
        if (unwrapped.opaqueTracker && espTrackers.has(rootDomain)) {
            continue;
        }

        // 1. Exact blacklisted domain or local Bloom filter hit
        const blacklistedHit = blacklist.find(bad => host === bad || host.endsWith("." + bad));
        const safeKnownHost = isOfficialProtectedDomain(host, rootDomain, protectedBrands) || espTrackers.has(rootDomain);
        const bloomHit = !blacklistedHit && !safeKnownHost && hitBloom(host, rootDomain);

        if (blacklistedHit) {
            hardBlock = true;
            structuralScore += 100;
            matchedUrls.push(targetUrl);
            const msg = "Blacklisted domain detected: " + blacklistedHit;
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "hard", msg);
        } else if (bloomHit) {
            hardBlock = true;
            structuralScore += 100;
            matchedUrls.push(targetUrl);
            const msg = "Known phishing domain detected (local threat list): " + (sharedHostingRoots.has(rootDomain) ? host : rootDomain);
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "hard", msg);
        }

        // 2. Direct IP address URL (IPv4 or IPv6)
        if (isIpHost(host)) {
            hardBlock = true;
            structuralScore += 95;
            matchedUrls.push(targetUrl);
            const msg = "Link points directly to an IP address instead of a domain";
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, host, "hard", msg);
        }

        // 3. @-authority spoofing (e.g., https://paypal.com@evil.com)
        if (parsedUrl.username || parsedUrl.password) {
            hardBlock = true;
            structuralScore += 95;
            matchedUrls.push(targetUrl);
            const msg = "Deceptive URL using '@' to hide real destination: " + host;
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "hard", msg);
        }

        // 4. Punycode or mixed-script homograph domain
        if (host.includes("xn--") || hasMixedScript(host)) {
            structuralScore += 35;
            matchedUrls.push(targetUrl);
            const msg = "Suspicious lookalike/punycode domain: " + host;
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
        }

        // 5. Brand lookalike / typosquatting in URL hostname (confusables + edit distance)
        for (const [brand, officialDomains] of Object.entries(protectedBrands)) {
            if (checkBrandMatch(brand, host, rootDomain, officialDomains)) {
                structuralScore += 35;
                matchedUrls.push(targetUrl);
                const msg = `Possible ${brand} impersonation domain: ${host}`;
                pushSignal(msg);
                recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
                break;
            }
        }

        // 6. URL shorteners and abuse-prone host suffixes/TLDs
        if (!foundShortener && shorteners.has(rootDomain)) {
            structuralScore += 15;
            foundShortener = true;
            const msg = "URL shortener hides final destination: " + rootDomain;
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
        }
        if (!foundSuspiciousHost && suspiciousHosts.some(suffix => host.endsWith(suffix))) {
            structuralScore += 15;
            foundSuspiciousHost = true;
            const msg = "Link uses a high-risk host or TLD: " + host;
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
        }

        // 6b. Brand-in-path + auth path on unofficial / free-hosting domain
        const decodedPath = safeDecode(parsedUrl.pathname).toLowerCase();
        if (!foundBrandInPath && !NEUTRAL_CONTENT_HOSTS.has(rootDomain) && !espTrackers.has(rootDomain) && PATH_AUTH_REGEX.test(decodedPath)) {
            const pathTokens = new Set(decodedPath.split(/[^a-z0-9]+/).filter(Boolean));
            for (const [brand, officialDomains] of Object.entries(protectedBrands)) {
                if (brand.length < 4 || officialDomains.includes(rootDomain)) continue;
                if (pathTokens.has(brand.toLowerCase())) {
                    foundBrandInPath = true;
                    structuralScore += 30;
                    matchedUrls.push(targetUrl);
                    const msg = `Suspicious ${brand} sign-in path on unofficial host: ${host}`;
                    pushSignal(msg);
                    recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
                    break;
                }
            }
        }

        // 6c. Free static hosting platform paired with credential/login path (never flagged alone)
        if (!foundHostingCredPath && freeHostingPlatforms.some(suffix => host.endsWith(suffix)) && HOSTING_CRED_REGEX.test(decodedPath)) {
            foundHostingCredPath = true;
            structuralScore += 20;
            matchedUrls.push(targetUrl);
            const msg = `Free hosting site (${rootDomain}) serves a login/verification page: ${host}`;
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
        }

        // 6d. Pre-filled victim email address in external query/hash parameters
        const decodedParams = safeDecode((parsedUrl.search || "") + (parsedUrl.hash || ""));
        if (!foundPrefilledEmail && !safeKnownHost && !sameBrandGroup(rootDomain, senderDomain, protectedBrands) && EMAIL_PATTERN.test(decodedParams)) {
            foundPrefilledEmail = true;
            structuralScore += 25;
            matchedUrls.push(targetUrl);
            const msg = "Link pre-fills an email address on an external domain: " + rootDomain;
            pushSignal(msg);
            recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
        }

        // 6e. Deep security-themed subdomain chain on unofficial host
        const hostLabels = host.split(".");
        if (!foundDeepSecSubdomain && !safeKnownHost && hostLabels.length >= 4 && host.length > rootDomain.length + 1) {
            const subPrefix = host.slice(0, host.length - rootDomain.length - 1);
            const subTokens = new Set(subPrefix.split(/[-._]+/).filter(Boolean));
            let secHits = 0;
            for (const word of SECURITY_SUBDOMAIN_WORDS) {
                if (subTokens.has(word)) secHits += 1;
            }
            if (secHits >= 2) {
                foundDeepSecSubdomain = true;
                structuralScore += 20;
                matchedUrls.push(targetUrl);
                const msg = "Deep security-themed subdomain chain: " + host;
                pushSignal(msg);
                recordLinkAlert(rawUrl, targetUrl, rootDomain, "warn", msg);
            }
        }
    }

    // Check bare blacklisted domains pasted without http:// (like "securinotice.start.page")
    for (const bareDomain of extractBareDomains(text)) {
        const lowerBare = bareDomain.toLowerCase();
        const bareRoot = getRootDomain(lowerBare);
        const blacklistedHit = blacklist.find(bad => lowerBare === bad || lowerBare.endsWith("." + bad));
        const safeKnownHost = isOfficialProtectedDomain(lowerBare, bareRoot, protectedBrands) || espTrackers.has(bareRoot);
        const bloomHit = !blacklistedHit && !safeKnownHost && hitBloom(lowerBare, bareRoot);
        if (blacklistedHit) {
            hardBlock = true;
            structuralScore += 100;
            pushSignal("Blacklisted domain detected: " + blacklistedHit);
        } else if (bloomHit) {
            hardBlock = true;
            structuralScore += 100;
            pushSignal("Known phishing domain detected (local threat list): " + (sharedHostingRoots.has(bareRoot) ? lowerBare : bareRoot));
        }
    }

    // 6f. Hidden HTML attacks: embedded <form> credential harvesters and javascript:/data:/vbscript: links
    for (const form of forms) {
        if (!form) continue;
        let externalAction = false;
        let actionRoot = "";
        if (form.action && /^https?:\/\//i.test(form.action)) {
            try {
                actionRoot = getRootDomain(new URL(form.action).hostname);
                externalAction = Boolean(actionRoot && !sameBrandGroup(actionRoot, senderDomain, protectedBrands));
            } catch {
                externalAction = true;
            }
        }
        if (form.hasPasswordInput || externalAction) {
            hardBlock = true;
            structuralScore += 95;
            const detail = form.hasPasswordInput
                ? "Email embeds a password input form (credential harvesting risk)"
                : `Email embeds a form submitting to an external domain (${actionRoot || "unknown"})`;
            pushSignal(detail);
            break;
        }
    }

    if (dangerousSchemes.length > 0) {
        hardBlock = true;
        structuralScore += 95;
        pushSignal("Email contains a potentially malicious script/data link");
    }

    // 7. DOM link text vs actual (unwrapped) href domain mismatch
    for (const link of domLinks) {
        if (!link || !link.href || !link.text) continue;
        const unwrapped = unwrapTrackingUrl(link.href, rules);
        if (unwrapped.opaqueTracker) continue; // never penalize opaque ESP trackers like SendGrid/Mailchimp

        let hrefRoot;
        try {
            hrefRoot = getRootDomain(new URL(unwrapped.effectiveUrl).hostname);
        } catch {
            continue;
        }
        const visibleDomains = extractBareDomains(link.text);
        for (const visibleDomain of visibleDomains) {
            const visibleRoot = getRootDomain(visibleDomain);
            if (visibleRoot && hrefRoot && !sameBrandGroup(visibleRoot, hrefRoot, protectedBrands)) {
                structuralScore += 40;
                const msg = `Link text (${visibleRoot}) does not match real destination (${hrefRoot})`;
                pushSignal(msg);
                recordLinkAlert(link.href, unwrapped.effectiveUrl, hrefRoot, "hard", msg);
                break;
            }
        }
    }

    // 8. Sender display-name spoofing (including multi-word brands), free-webmail BEC, Reply-To, and viaDomain
    if (senderName && senderDomain) {
        const lowerName = senderName.toLowerCase();
        const normalizedName = lowerName.replace(/[^a-z0-9]+/g, " ").trim();
        const nameTokens = normalizedName.split(/\s+/).filter(Boolean);
        const embeddedEmailDomain = extractDomainFromEmail(senderName);

        if (embeddedEmailDomain && !sameBrandGroup(embeddedEmailDomain, senderDomain, protectedBrands)) {
            structuralScore += 30;
            pushSignal(`Sender name contains different domain (${embeddedEmailDomain}) than actual sender (${senderDomain})`);
        } else {
            let matchedDisplayBrand = false;
            for (const [displayPhrase, brandKey] of Object.entries(brandDisplayNames)) {
                const officialDomains = protectedBrands[brandKey] || [];
                const phraseRegex = new RegExp("\\b" + escapeRegex(displayPhrase.toLowerCase()) + "\\b");
                if (phraseRegex.test(normalizedName) && !officialDomains.includes(senderDomain)) {
                    structuralScore += 30;
                    pushSignal(`Sender claims to be ${displayPhrase} from unofficial domain: ${senderDomain}`);
                    matchedDisplayBrand = true;
                    break;
                }
            }
            if (!matchedDisplayBrand) {
                for (const [brand, officialDomains] of Object.entries(protectedBrands)) {
                    if (nameTokens.includes(brand) && !officialDomains.includes(senderDomain)) {
                        structuralScore += 30;
                        pushSignal(`Sender claims to be ${brand} from unofficial domain: ${senderDomain}`);
                        break;
                    }
                }
            }
        }

        if (isFreeWebmail && WEBMAIL_ROLE_REGEX.test(normalizedName)) {
            structuralScore += 25;
            pushSignal(`Institutional role name (${senderName.trim()}) sent from free webmail (${senderDomain})`);
        }
    }

    const replyToDomain = extractDomainFromEmail(replyTo);
    if (replyToDomain && senderDomain && !sameBrandGroup(replyToDomain, senderDomain, protectedBrands)) {
        structuralScore += 20;
        pushSignal(`Reply-To domain (${replyToDomain}) differs from sender (${senderDomain})`);
    }

    if (viaDomain) {
        const viaRoot = getRootDomain(viaDomain);
        const viaSafe = espTrackers.has(viaRoot) || sameBrandGroup(viaRoot, senderDomain, protectedBrands) ||
            isOfficialProtectedDomain(viaDomain, viaRoot, protectedBrands);
        if (!viaSafe) {
            const viaBlacklisted = blacklist.find(bad => viaDomain === bad || viaDomain.endsWith("." + bad));
            if (viaBlacklisted || hitBloom(viaDomain, viaRoot)) {
                hardBlock = true;
                structuralScore += 100;
                pushSignal("Relay/via domain is on the known phishing list: " + viaRoot);
            } else if (suspiciousHosts.some(suffix => viaDomain.endsWith(suffix))) {
                structuralScore += 20;
                pushSignal("Email relayed via high-risk domain: " + viaDomain);
            }
        }
    }

    // 9. Dangerous attachment extensions (double-ext & executables hard-block; attachment-only stay soft)
    const doubleExtPattern = /\b[\w-]+\.(?:pdf|doc|docx|xls|xlsx|jpg|png|txt)(\.(?:exe|scr|bat|cmd|js|vbs|ps1|hta|msi|jar))\b/i;
    const textWithoutUrls = text.replace(URL_PATTERN, " ");
    const allAttachmentSources = [...attachments, textWithoutUrls];
    let foundDoubleExt = false;

    for (const source of allAttachmentSources) {
        if (!source) continue;
        const doubleMatch = source.match(doubleExtPattern);
        if (doubleMatch && !foundDoubleExt) {
            hardBlock = true;
            structuralScore += 95;
            foundDoubleExt = true;
            hasDangerousAttachment = true;
            pushSignal("Suspicious double-extension file detected: " + doubleMatch[0]);
            break;
        }
    }

    if (!foundDoubleExt) {
        const execAttachHit = attachments.find(name => {
            const lowerName = (name || "").toLowerCase();
            return dangerousExtensions.some(ext => lowerName.endsWith(ext));
        });
        if (execAttachHit) {
            const extMatch = execAttachHit.toLowerCase().match(/\.[a-z0-9]+$/);
            hardBlock = true;
            structuralScore += 95;
            hasDangerousAttachment = true;
            pushSignal("Executable/high-risk attachment detected: " + (extMatch ? extMatch[0] : execAttachHit));
        } else {
            const softAttachHit = attachments.find(name => {
                const lowerName = (name || "").toLowerCase();
                return attachmentOnlyExtensions.some(ext => lowerName.endsWith(ext));
            });
            if (softAttachHit) {
                const extMatch = softAttachHit.toLowerCase().match(/\.[a-z0-9]+$/);
                const ext = extMatch ? extMatch[0] : "";
                // .zip archives alone stay below suspicious threshold unless paired with other cues; .html/.htm/.js stay higher
                structuralScore += ext === ".zip" ? 15 : 30;
                hasDangerousAttachment = true;
                pushSignal("Potentially dangerous attachment type detected: " + (ext || softAttachHit));
            } else {
                // check executable-only extensions (excluding .com) against non-URL body text
                const lowerTextNoUrls = textWithoutUrls.toLowerCase();
                for (const ext of dangerousExtensions) {
                    if (BODY_SKIP_EXTENSIONS.has(ext)) continue;
                    const extRegex = new RegExp("\\b[\\w-]+" + escapeRegex(ext) + "\\b", "i");
                    if (lowerTextNoUrls.match(extRegex)) {
                        hardBlock = true;
                        structuralScore += 95;
                        hasDangerousAttachment = true;
                        pushSignal("Executable/high-risk attachment detected: " + ext);
                        break;
                    }
                }
            }
        }
    }

    // 10. Word-boundary keyword matching without double-counting overlapping phrases
    const normalizedText = lowerEmail.replace(/\s+/g, " ");
    const matchedSpans = [];
    const matchedByCategory = {};
    let keywordScore = 0;

    if (rules.keywords && !Array.isArray(rules.keywords)) {
        for (const [category, phrases] of Object.entries(rules.keywords)) {
            const sortedPhrases = [...phrases].sort((a, b) => b.length - a.length);
            for (const phrase of sortedPhrases) {
                const phraseRegex = new RegExp("\\b" + escapeRegex(phrase.toLowerCase()) + "\\b", "g");
                let match;
                while ((match = phraseRegex.exec(normalizedText)) !== null) {
                    const start = match.index;
                    const end = start + match[0].length;
                    const overlaps = matchedSpans.some(([s, e]) => !(end <= s || start >= e));
                    if (overlaps) continue;
                    matchedSpans.push([start, end]);
                    if (!matchedByCategory[category]) {
                        matchedByCategory[category] = [];
                        keywordScore += 10;
                    }
                    if (!matchedByCategory[category].includes(phrase)) {
                        matchedByCategory[category].push(phrase);
                    }
                }
            }
        }
    }

    const cappedKeywordScore = Math.min(30, keywordScore);
    if (cappedKeywordScore > 0) {
        const summary = Object.entries(matchedByCategory)
            .map(([category, hits]) => `${category} (${hits.join(", ")})`)
            .join("; ");
        pushSignal("Phishing language cues: " + summary);
    }

    // QR-code phishing (quishing) structural escalation when paired with image or short lure body
    if (matchedByCategory.quishing && (emailMeta.hasEmbeddedImage || text.length < 400)) {
        structuralScore += 25;
        pushSignal("Potential QR-code phishing (quishing) lure detected");
    }

    const ruleScore = structuralScore + cappedKeywordScore;

    // check whether every parsed non-opaque DOM link aligns with a non-webmail sender domain
    let parsedDomLinkCount = 0;
    let allDomLinksMatchSender = true;
    for (const link of domLinks) {
        if (!link || !link.href) continue;
        const unwrapped = unwrapTrackingUrl(link.href, rules);
        if (unwrapped.opaqueTracker) continue; // opaque ESP tracker does not break alignment
        let hrefRoot;
        try {
            hrefRoot = getRootDomain(new URL(unwrapped.effectiveUrl).hostname);
        } catch {
            continue;
        }
        if (!hrefRoot) continue;
        parsedDomLinkCount += 1;
        if (!sameBrandGroup(hrefRoot, senderDomain, protectedBrands)) {
            allDomLinksMatchSender = false;
        }
    }
    const linksMatchSender = Boolean(
        senderDomain &&
        !isFreeWebmail &&
        parsedDomLinkCount > 0 &&
        allDomLinksMatchSender &&
        !hardBlock &&
        structuralScore === 0
    );

    return {
        hardBlock,
        hasDangerousAttachment,
        structuralScore,
        keywordScore: cappedKeywordScore,
        ruleScore,
        signals,
        matchedUrls: [...new Set(matchedUrls)],
        linkAlerts,
        senderDomain,
        isFreeWebmail,
        linksMatchSender,
    };
}
