# Generates balanced, high-diversity legitimate and contrastive phishing transactional emails
# Offsets legacy Nazario/Enron brand and phrasing skews (login, your account, PayPal, USD, did not)
# while keeping symmetric greetings, footers, lengths, and unbranded examples across both classes

import json
import os
import random
import shutil
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
ROOT_DIR = os.path.abspath(os.path.join(DATA_DIR, ".."))
HARNESS_DATA_DIR = os.path.join(ROOT_DIR, "harness", "training-data")

sys.path.insert(0, SCRIPT_DIR)
from clean2 import cleaner

RNG = random.Random(20261219)

BANK_BRANDS = [
    ("Chase", "chase.com", "1-800-935-9935"),
    ("Bank of America", "bankofamerica.com", "1-800-432-1000"),
    ("Wells Fargo", "wellsfargo.com", "1-800-869-3557"),
    ("Fifth Third Bank", "53.com", "1-800-972-3030"),
    ("Capital One", "capitalone.com", "1-877-383-4802"),
    ("Citi", "citi.com", "1-800-374-9700"),
    ("US Bank", "usbank.com", "1-800-872-2657"),
    ("PNC", "pnc.com", "1-888-762-2265"),
    ("American Express", "americanexpress.com", "1-800-528-4800"),
    ("Discover", "discover.com", "1-800-347-2683"),
    ("Harbor Credit Union", "harborcu.org", "1-800-555-0142"),
    ("Keystone Savings", "keystonesavings.com", "1-888-555-0174"),
    ("Riverbend Bank", "riverbendbank.com", "1-800-555-0198"),
]

GAMING_BRANDS = [
    ("Steam", "steampowered.com"),
    ("PlayStation", "playstation.com"),
    ("Xbox", "xbox.com"),
    ("Epic Games", "epicgames.com"),
    ("Nintendo", "nintendo.com"),
    ("Battle.net", "battlenet.com"),
    ("PixelVault", "pixelvault.org"),
    ("ArcadeHub", "arcadehub.net"),
]

RETAIL_BRANDS = [
    ("Amazon", "amazon.com"),
    ("eBay", "ebay.com"),
    ("Walmart", "walmart.com"),
    ("Target", "target.com"),
    ("Best Buy", "bestbuy.com"),
    ("Costco", "costco.com"),
    ("USPS", "usps.com"),
    ("UPS", "ups.com"),
    ("FedEx", "fedex.com"),
    ("Northstar Supply", "northstarsupply.com"),
    ("Greenleaf Market", "greenleafmarket.com"),
]

TECH_BRANDS = [
    ("Apple", "apple.com"),
    ("Microsoft", "microsoft.com"),
    ("Google", "google.com"),
    ("YouTube", "youtube.com"),
    ("YouTube Premium", "youtube.com"),
    ("GitHub", "github.com"),
    ("GitLab", "gitlab.com"),
    ("Netflix", "netflix.com"),
    ("Spotify", "spotify.com"),
    ("Dropbox", "dropbox.com"),
    ("Adobe", "adobe.com"),
    ("Notion", "notion.so"),
    ("Discord", "discord.com"),
    ("LinkedIn", "linkedin.com"),
    ("DocuSign", "docusign.com"),
    ("AT&T", "att.com"),
    ("Verizon", "verizon.com"),
    ("T-Mobile", "t-mobile.com"),
    ("NoteSync", "notesync.io"),
    ("CloudDrive", "clouddrive.io"),
]

CHECKOUT_BRANDS = [
    ("Tebex", "tebex.io"),
    ("Stripe", "stripe.com"),
    ("Paddle", "paddle.com"),
    ("Shopify", "shopify.com"),
    ("Gumroad", "gumroad.com"),
    ("Apple", "apple.com"),
    ("Square", "squareup.com"),
    ("FastSpring", "fastspring.com"),
    ("PayPal", "paypal.com"),
]

PROMO_BRANDS = [
    ("YouTube Premium", "youtube.com"),
    ("YouTube Music", "youtube.com"),
    ("Spotify", "spotify.com"),
    ("Netflix", "netflix.com"),
    ("Apple TV+", "apple.com"),
    ("Adobe", "adobe.com"),
    ("Notion", "notion.so"),
    ("Discord", "discord.com"),
    ("Dropbox", "dropbox.com"),
    ("Google Workspace", "google.com"),
    ("Amazon Prime", "amazon.com"),
]

PAYMENT_BRANDS = [
    ("PayPal", "paypal.com"),
    ("Venmo", "venmo.com"),
    ("Coinbase", "coinbase.com"),
    ("Zelle", "zellepay.com"),
    ("Cash App", "cash.app"),
    ("Stripe", "stripe.com"),
    ("Square", "squareup.com"),
    ("Chase", "chase.com"),
    ("Fifth Third Bank", "53.com"),
]

UTILITY_BRANDS = [
    ("Metro Electric", "metroelectric.com"),
    ("ClearWater Utility", "clearwaterservices.org"),
    ("Pinecrest Health", "pinecresthealth.org"),
    ("Valley Auto Insurance", "valleyautoins.com"),
    ("AT&T", "att.com"),
    ("Verizon", "verizon.com"),
    ("T-Mobile", "t-mobile.com"),
    ("Civic Fiber", "civicfiber.net"),
]

TRAVEL_BRANDS = [
    ("Delta", "delta.com"),
    ("United", "united.com"),
    ("Airbnb", "airbnb.com"),
    ("Uber", "uber.com"),
    ("Skylark Airlines", "skylarkair.com"),
    ("Harborview Hotels", "harborviewhotels.com"),
]

# Higher legitimate sampling weights offset brands heavily skewed toward phishing in legacy Nazario/AI sets
LEGIT_BOOST_WEIGHTS = {
    "PayPal": 6,
    "Apple": 4,
    "Amazon": 3,
    "Microsoft": 3,
    "Steam": 3,
    "Netflix": 3,
    "Spotify": 3,
    "Google": 2,
    "GitHub": 2,
    "Chase": 2,
    "Fifth Third Bank": 3,
    "Bank of America": 3,
    "Wells Fargo": 3,
    "YouTube": 3,
    "YouTube Premium": 3,
    "Tebex": 3,
    "Stripe": 2,
}

PHISH_TLDS = ["com", "net", "org", "co", "support"]
PHISH_PREFIXES = ["security", "verify", "accounts", "help", "alerts", "billing", "portal", "support", "auth", "care"]
PHISH_NOUNS = ["desk", "center", "check", "update", "notice", "team", "service", "status", "review", "access"]

GAMES = [
    "Horizon Tactics", "Orbit Drift", "Cinder Keep", "Railroad Frontier",
    "Harbor Builder", "Skyline Kart", "Timber Saga", "Deepwater Ops",
    "Echoes of Valen", "Solar Pioneers", "Neon Circuit", "Starlight Odyssey",
    "Summit Rally", "Iron Harbor", "Voxel Quest", "Nightfall Protocol",
    "Alpine Crossing", "Copper Station", "Driftwood Isle", "Glacier Run",
]

ITEMS = [
    "ceramic mug", "USB-C cable", "insulated flask", "canvas backpack",
    "keycap set", "wireless mouse", "flannel shirt", "field guide book",
    "cast iron pan", "desk lamp", "running socks", "espresso tamper",
    "leather journal", "lunch container", "bluetooth speaker", "wool beanie",
    "mechanical pencil", "phone charger", "travel adapter", "coffee grinder",
    "desk mat", "reading glasses", "steel kettle", "bike lock",
]

MERCHANTS = [
    "Corner Grocer", "Midtown Pharmacy", "Station Fuel", "Parkview Cafe",
    "Eastside Bakery", "Transit Rail", "Valley Hardware", "Downtown Cinema",
    "Fresh Market", "City Parking", "Book Nook", "Harbor Bistro",
    "Auto Parts Co", "Pet Pantry", "Garden Center", "Subway Deli",
    "Oak Street Diner", "Riverside Supply", "Maple Street Books", "Westside Grill",
    "Northside Hardware", "Green Tea House", "Bay Bakery", "Central Market",
]

DEVICES = [
    "Windows desktop in Columbus", "iPhone in Austin", "MacBook Air in Denver",
    "Android tablet in Seattle", "Linux laptop in Raleigh", "iPad in Chicago",
    "Chrome on macOS in Boston", "Firefox on Windows in Portland",
    "Edge on Windows in Miami", "Safari on iOS in Phoenix",
    "Chrome on Linux in Atlanta", "Safari on macOS in Seattle",
]

FIRST_NAMES = [
    "Alex", "Morgan", "Jordan", "Taylor", "Sam", "Casey", "Riley", "Avery",
    "Jamie", "Devon", "Quinn", "Hannah", "Nolan", "Priya", "Marcus", "Elena",
    "Omar", "Lucas", "Maya", "Grant", "Tessa", "Noah", "Leah", "Caleb",
    "Brianna", "Trevor", "Sophia", "Isaac", "Claire", "Mateo", "Grace", "Owen",
    "Kira", "Darius", "Naomi", "Victor", "Toby", "Sienna", "Hector", "Mina",
]

MONTHS = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
]


def chooseBrand(pool, isLegit):
    if not isLegit:
        return RNG.choice(pool)
    weights = [LEGIT_BOOST_WEIGHTS.get(entry[0], 1) for entry in pool]
    return RNG.choices(pool, weights=weights, k=1)[0]


def randAmt(low=6.0, high=289.0):
    return f"{RNG.uniform(low, high):.2f}"


def randMoney(low=6.0, high=289.0):
    amt = randAmt(low, high)
    return f"${amt} USD" if RNG.random() < 0.35 else f"${amt}"


def randDigits(n=4):
    return "".join(str(RNG.randint(0, 9)) for _ in range(n))


def randCode(n=6):
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(RNG.choice(chars) for _ in range(n))


def randDate():
    return f"{RNG.choice(MONTHS)} {RNG.randint(1, 28)}"


def randRef():
    return f"{RNG.choice('ABCDEFGHJKLMNPQRSTUVWXYZ')}{RNG.randint(100, 999)}{randDigits(4)}"


def didNot():
    # symmetric contraction distribution (~65% "did not", ~35% "didn't") in both classes
    return "did not" if RNG.random() < 0.65 else "didn't"


def loginPhrase():
    return RNG.choice(["login", "log in", "sign in"])


def maybeImmediately():
    return " immediately" if RNG.random() < 0.40 else ""


def signInAt(dom, brand=""):
    options = [
        f"log in to {dom}",
        f"sign in to {dom}",
        f"log in to your {brand} account at {dom}" if brand else f"log in to your account at {dom}",
        f"sign in to your account on {dom}",
    ]
    return RNG.choice(options)


def billingTarget():
    return RNG.choice(["billing information", "billing history", "payment options", "subscription settings"])


def settingsTarget(dom):
    return RNG.choice(["go to account settings", "open your account settings", f"log in to {dom}", f"sign in to {dom}"])


def randGreeting():
    choice = RNG.choice(["", "", "hi", "hello", "dear_user", "dear_customer", "hi_name", "hello_name"])
    name = RNG.choice(FIRST_NAMES)
    return {
        "": "",
        "hi": "Hi, ",
        "hello": "Hello, ",
        "dear_user": "Dear user, ",
        "dear_customer": "Dear customer, ",
        "hi_name": f"Hi {name}, ",
        "hello_name": f"Hello {name}, ",
    }[choice]


def maybeSharedFooter(brand, domain):
    # identical 50/50 footer pool for BOTH legit and phishing
    if RNG.random() < 0.50:
        return ""
    if not brand:
        footers = [
            " Please do not reply directly to this automated message.",
            " You received this alert because of activity on your account.",
            " Questions? Visit the Help Center or Privacy Policy online.",
            " Manage your email preferences anytime in account settings.",
        ]
    else:
        footers = [
            f" Please do not reply directly to this automated {brand} message.",
            f" To manage your email preferences or unsubscribe, visit {domain}.",
            f" You received this alert because of activity on your {brand} account.",
            f" Questions? Visit the {brand} Help Center or Privacy Policy online.",
            f" Copyright 2026 {brand}. All rights reserved.",
        ]
    return RNG.choice(footers)


def phishCallToAction(brand):
    mode = RNG.random()
    if mode < 0.35:
        return RNG.choice([
            "click the link below",
            "use the verification button below",
            "open the resolution portal attached",
            "follow the secure link provided below",
        ])
    if mode < 0.70:
        return "reply directly to this message"
    slug = (brand or "account").lower().replace(" ", "").replace(".", "")
    host = f"{slug}-{RNG.choice(PHISH_PREFIXES)}-{RNG.choice(PHISH_NOUNS)}.{RNG.choice(PHISH_TLDS)}"
    return f"visit https://{host}/{RNG.choice(['verify', 'confirm', 'update', 'review', 'auth'])}"


def buildCategories():
    legit = []
    phish = []

    def add(target, subject, body, brand, domain):
        fullBody = (body.strip() + maybeSharedFooter(brand, domain)).strip()
        cleanedSubj = cleaner(subject)
        cleanedBody = cleaner(fullBody)
        if cleanedBody:
            target.append({
                "subject": cleanedSubj,
                "body": cleanedBody,
                "label": "legit" if target is legit else "phishing",
                "source": "transactional_legit" if target is legit else "transactional_phish",
                "date": None,
            })

    # Category 1: Bank / debit & credit card alerts (74 legit + 70 phish)
    for i in range(74):
        bank, dom, phone = chooseBrand(BANK_BRANDS, True)
        merch = RNG.choice(MERCHANTS)
        money = randMoney(7, 450)
        last4 = randDigits(4)
        g = randGreeting()
        neg = didNot()
        lp = loginPhrase()
        s = i % 9
        if s == 0:
            stmtNote = f" You can {signInAt(dom)} to view your statement." if RNG.random() < 0.50 else ""
            add(legit, f"{bank} card purchase alert",
                f"{g}a {money} purchase at {merch} posted to your account card ending in {last4} on {randDate()}. If this was you, nothing is needed. If you {neg} make this charge, contact customer service{maybeImmediately()} at {phone}.{stmtNote}", bank, dom)
        elif s == 1:
            add(legit, f"Transaction alert from {bank}",
                f"{g}your debit card ending in {last4} was charged {money} by {merch}. If you {neg} authorize it, call the number on the back of your card{maybeImmediately()}.", bank, dom)
        elif s == 2:
            add(legit, f"{bank} online statement ready",
                f"{g}your monthly statement for your account ending {last4} is ready. Open the official app or {signInAt(dom)} to manage your preferences.", bank, dom)
        elif s == 3:
            add(legit, f"Direct deposit posted to {bank}",
                f"{g}payroll deposit of {randMoney(900, 3800)} cleared in your account ending {last4}. View balance inside {dom}.", bank, dom)
        elif s == 4:
            add(legit, f"Card-not-present notice {last4}",
                f"{g}an online charge of {money} with {merch} was approved on your account card {last4}. {signInAt(dom)} or call {phone}{maybeImmediately()} if unrecognized.", bank, dom)
        elif s == 5:
            add(legit, f"Balance summary for {bank}",
                f"{g}your account balance is below the ${RNG.randint(100, 600)} alert level you chose. Visit {dom} whenever convenient to manage your transfers.", bank, dom)
        elif s == 6:
            add(legit, f"{bank} payment confirmation",
                f"{g}we received your scheduled payment of {money} for your account on {randDate()}. Keep this receipt for your records.", bank, dom)
        elif s == 7:
            verb = RNG.choice(["authorized", "approved", "processed"])
            cardType = RNG.choice(["debit card", "credit card", "checking card"])
            support = RNG.choice(["customer service", "member support", "card services"])
            imm = maybeImmediately()
            add(legit, f"{bank} debit card activity notice",
                f"{g}a purchase of {money} at {merch} was {verb} on your {cardType} ending in {last4}. If you {neg} recognize this activity, please contact {support}{imm} by calling {phone} or {signInAt(dom)}.", bank, dom)
        else:
            add(legit, f"{bank} card authorization alert",
                f"{g}we authorized {money} on your card ending in {last4} for {merch} on {randDate()}. No action is needed if you made this purchase; otherwise call {phone}{maybeImmediately()} or {signInAt(dom)} to review your statement.", bank, dom)

    for i in range(70):
        bank, dom, _ = chooseBrand(BANK_BRANDS, False)
        merch = RNG.choice(MERCHANTS)
        money = randMoney(7, 450)
        last4 = randDigits(4)
        g = randGreeting()
        neg = didNot()
        cta = phishCallToAction(bank)
        p = i % 9
        if p == 0:
            add(phish, f"{bank} suspicious purchase hold",
                f"{g}a {money} charge at {merch} is waiting on card {last4}. If you {neg} make it, cancel before posting: {cta} with your card number, CVV, and password.", bank, dom)
        elif p == 1:
            add(phish, f"{bank} account locked notice",
                f"{g}unusual card activity forced a freeze on your account at {bank}. Restore access within 24 hours: {cta} with your PIN and login credentials.", bank, dom)
        elif p == 2:
            add(phish, f"Verify {bank} card ownership",
                f"{g}our system flagged card ending {last4}. Send your username, password, and the one-time text code so staff can release the hold, or {cta}.", bank, dom)
        elif p == 3:
            add(phish, f"Urgent {bank} profile deactivation",
                f"{g}your {bank} online banking profile shuts down tonight unless you validate your routing number, SSN, and password. Please {cta} right now.", bank, dom)
        elif p == 4:
            add(phish, f"Pending wire approval for {bank}",
                f"{g}an outgoing wire of {randMoney(1500, 8200)} needs urgent sign-off. Provide your banking password and security answers; {cta}.", bank, dom)
        elif p == 5:
            add(phish, f"{bank} card security check",
                f"{g}failure to confirm your billing PIN and debit card digits today cancels your {bank} card {last4}. Stop cancellation: {cta}.", bank, dom)
        elif p == 6:
            add(phish, f"Fraud claim refund from {bank}",
                f"{g}we reversed {money} for {merch}. Confirm your bank login credentials and social security digits to deposit the refund: {cta}.", bank, dom)
        elif p == 7:
            add(phish, f"{bank} unauthorized card alert",
                f"{g}a {money} purchase was authorized on your debit card ending in {last4}. If you {neg} recognize this charge, stop it immediately by sending your card PIN, CVV, and banking password: {cta}.", bank, dom)
        else:
            add(phish, f"{bank} card authorization hold",
                f"{g}we detected an unverified {money} debit authorization at {merch}. Reply with your online banking login and SMS code right now or {cta} so your card is not permanently canceled.", bank, dom)

    # Category 2: Gaming & digital store receipts / guard codes (62 legit + 58 phish)
    for i in range(62):
        store, dom = chooseBrand(GAMING_BRANDS, True)
        game = RNG.choice(GAMES)
        money = randMoney(4, 79)
        code = randCode(5)
        user = f"{RNG.choice(FIRST_NAMES).lower()}{randDigits(3)}"
        ref = randRef()
        g = randGreeting()
        neg = didNot()
        s = i % 7
        if s == 0:
            add(legit, f"{store} purchase receipt {ref}",
                f"{g}thanks for buying {game} on {store}. Your account {user}, total {money}. {signInAt(dom, store)} to manage your library or receipt history.", store, dom)
        elif s == 1:
            add(legit, f"Your {store} login code",
                f"{g}use this one-time login code for your account {user} on {RNG.choice(DEVICES)}: {code}. If you {neg} start this login attempt, change your password{maybeImmediately()} in settings.", store, dom)
        elif s == 2:
            add(legit, f"{store} refund processed",
                f"{g}refund {ref} for {game} ({money}) is approved and returning to your original payment method in 3 to 7 days. Check {dom} for status.", store, dom)
        elif s == 3:
            add(legit, f"Wallet funds added on {store}",
                f"{g}{randMoney(10, 50)} was added to your account wallet {user} under confirmation {ref}. Enjoy your next download inside {store}.", store, dom)
        elif s == 4:
            add(legit, f"Two-step login code for {store}",
                f"{g}here is the {store} login verification code requested for your account {user}: {code}. Never share this code with anyone.", store, dom)
        elif s == 5:
            add(legit, f"{store} wishlist discount alert",
                f"{g}{game} is {RNG.choice([20, 35, 50, 70])}% off this week. Open {dom} to manage your wishlist alerts before the sale ends.", store, dom)
        else:
            add(legit, f"{store} access code",
                f"{g}your login code for {store} user {user} is {code}. If you {neg} try to access your account from {RNG.choice(DEVICES)}, ignore this or update your password.", store, dom)

    for i in range(58):
        store, dom = chooseBrand(GAMING_BRANDS, False)
        game = RNG.choice(GAMES)
        money = randMoney(4, 79)
        user = f"{RNG.choice(FIRST_NAMES).lower()}{randDigits(3)}"
        g = randGreeting()
        neg = didNot()
        cta = phishCallToAction(store)
        p = i % 7
        if p == 0:
            add(phish, f"{store} account ban pending",
                f"{g}multiple reports were filed against {user} on {store}. Stop permanent suspension within 12 hours by entering your password and guard code; {cta}.", store, dom)
        elif p == 1:
            add(phish, f"Confirm {store} item trade",
                f"{g}a high-value {game} trade awaits authorization. Provide your {store} username, password, and mobile authenticator code immediately; {cta}.", store, dom)
        elif p == 2:
            add(phish, f"Free {store} wallet gift card",
                f"{g}your profile {user} qualified for a $100 {store} balance reward. Redeem before tonight by submitting your password and email code: {cta}.", store, dom)
        elif p == 3:
            add(phish, f"Cancel unauthorized {store} buy",
                f"{g}someone charged {money} for {game} on {store}. If you {neg} approve it, reply with your guard code and password or {cta}.", store, dom)
        elif p == 4:
            add(phish, f"{store} security migration due",
                f"{g}all {store} accounts must confirm login credentials before midnight to keep owned games. Complete the check now: {cta}.", store, dom)
        elif p == 5:
            add(phish, f"{store} developer gift claim",
                f"{g}send us your {store} login name, current password, and backup code so we can transfer your bonus {game} bundle right away.", store, dom)
        else:
            add(phish, f"Fraud alert on {store} wallet",
                f"{g}your {store} wallet was frozen after suspicious gift purchases. Verify card CVV and login password immediately: {cta}.", store, dom)

    # Category 3: E-commerce orders, shipping, delivery & returns (62 legit + 58 phish, ~15% unbranded)
    for i in range(62):
        unbranded = (i % 6 == 0)
        if unbranded:
            store, dom = "", ""
            sellerLabel = "with us"
        else:
            store, dom = chooseBrand(RETAIL_BRANDS, True)
            sellerLabel = f"at {store}"
        item = RNG.choice(ITEMS)
        money = randMoney(12, 260)
        oid = randRef()
        g = randGreeting()
        s = i % 6
        if s == 0:
            add(legit, f"Order {oid} update",
                f"{g}thank you for shopping {sellerLabel}. Your order {oid} ({item}, {money}) is confirmed. Visit your account to track your delivery or manage your payment settings.", store, dom)
        elif s == 1:
            add(legit, f"Your order {oid} is on the way",
                f"{g}your {item} from order {oid} left our fulfillment center on {randDate()}. Open your account anytime to track your shipment.", store, dom)
        elif s == 2:
            add(legit, f"Delivered package {oid}",
                f"{g}order {oid} ({item}) arrived at your address. Use your account login if you want to manage your return or view receipt details.", store, dom)
        elif s == 3:
            add(legit, f"Refund issued for {oid}",
                f"{g}we scanned your returned {item} ({oid}). Your {money} refund returns to your original payment method in 5 business days.", store, dom)
        elif s == 4:
            add(legit, f"Order pickup ready {oid}",
                f"{g}order {oid} is waiting at pickup. Bring photo ID or open your order screen when arriving.", store, dom)
        else:
            add(legit, f"Saved item back in stock",
                f"{g}the {item} you bookmarked {sellerLabel} is available again. Sign in to your account to manage your saved items. No charge occurred.", store, dom)

    for i in range(58):
        unbranded = (i % 6 == 0)
        store, dom = ("", "") if unbranded else chooseBrand(RETAIL_BRANDS, False)
        label = "our store" if unbranded else store
        item = RNG.choice(ITEMS)
        money = randMoney(12, 260)
        oid = randRef()
        g = randGreeting()
        neg = didNot()
        cta = phishCallToAction(store)
        p = i % 6
        if p == 0:
            add(phish, f"{label} customs fee unpaid",
                f"{g}package {oid} is stuck for an unpaid $3.95 duty fee. Submit your credit card and address within 24 hours or it will be destroyed; {cta}.", store, dom)
        elif p == 1:
            add(phish, f"Stop {randMoney(450, 1900)} order hold",
                f"{g}we held a large order {oid} on {label}. If you {neg} place it, cancel by confirming your password and card CVV: {cta}.", store, dom)
        elif p == 2:
            add(phish, f"Missing address for box {oid}",
                f"{g}carrier cannot deliver your {item}. Confirm billing details, card number, and email password right away to reschedule: {cta}.", store, dom)
        elif p == 3:
            add(phish, f"Double charge refund {oid}",
                f"{g}you were billed twice ({money}) for order {oid}. Claim an instant reversal by entering your debit PIN and bank login: {cta}.", store, dom)
        elif p == 4:
            add(phish, f"Claim prize delivery {oid}",
                f"{g}your receipt {oid} won a tablet giveaway. Pay $1.99 shipping and enter your card digits and login password: {cta}.", store, dom)
        else:
            add(phish, f"Order verification hold {oid}",
                f"{g}reply with your account email, password, and last four SSN digits to clear order {oid} before cancellation.", store, dom)

    # Category 4: Account security & 2FA / OTP alerts (62 legit + 58 phish)
    for i in range(62):
        app, dom = chooseBrand(TECH_BRANDS, True)
        dev = RNG.choice(DEVICES)
        code = randDigits(6)
        g = randGreeting()
        neg = didNot()
        s = i % 6
        if s == 0:
            add(legit, f"New login on {app}",
                f"{g}your {app} account had a new login from {dev}. If this was you, ignore this alert. If you {neg} do this, {signInAt(dom)} to review security settings{maybeImmediately()}.", app, dom)
        elif s == 1:
            add(legit, f"{app} login code {code}",
                f"{g}enter {code} to complete your login to {app}. Expires in 10 minutes. If you {neg} request this code, ignore this message.", app, dom)
        elif s == 2:
            add(legit, f"Two-factor enabled on {app}",
                f"{g}two-step verification was turned on for your account on {app} ({randDate()}). {signInAt(dom)} to update your password{maybeImmediately()} if you {neg} make this change.", app, dom)
        elif s == 3:
            add(legit, f"Recovery contact updated",
                f"{g}a recovery email was saved to your account on {app} from {dev}. No action is needed if you did this.", app, dom)
        elif s == 4:
            add(legit, f"Security review reminder",
                f"{g}it has been a year since you reviewed active logins on {app}. Manage your account devices anytime on {dom}.", app, dom)
        else:
            add(legit, f"Connected app revoked on {app}",
                f"{g}an older authorization was removed from your account on {randDate()}. That tool will ask for a fresh login next time.", app, dom)

    for i in range(58):
        app, dom = chooseBrand(TECH_BRANDS, False)
        code = randDigits(6)
        g = randGreeting()
        neg = didNot()
        cta = phishCallToAction(app)
        p = i % 6
        if p == 0:
            add(phish, f"{app} unauthorized access reply",
                f"{g}an unknown login from overseas accessed your {app} account. Reply now with your current password and 2FA code so security can lock them out.", app, dom)
        elif p == 1:
            add(phish, f"{app} 2FA token expired",
                f"{g}your two-factor protection expired today. Enter your password and backup recovery phrase within 6 hours or lose access: {cta}.", app, dom)
        elif p == 2:
            add(phish, f"{app} leaked password check",
                f"{g}your {app} login appeared in a data leak. Confirm identity by entering both your old password and new password right now: {cta}.", app, dom)
        elif p == 3:
            add(phish, f"{app} account deleted in 24 hours",
                f"{g}suspicious activity triggered deletion of your {app} account. Sign in with your credentials to stop removal: {cta}.", app, dom)
        elif p == 4:
            add(phish, f"Approve {app} device or lock",
                f"{g}if you {neg} approve session {code} on {app}, send your passcode and authenticator digits immediately, or {cta}.", app, dom)
        else:
            add(phish, f"Mandatory {app} login check",
                f"{g}verify your {app} username, password, and phone verification code before midnight to avoid permanent account lock: {cta}.", app, dom)

    # Category 5: Password reset & account change confirmations (62 legit + 58 phish, ~15% unbranded)
    for i in range(62):
        unbranded = (i % 6 == 0)
        app, dom = ("", "") if unbranded else chooseBrand(TECH_BRANDS, True)
        acctLabel = "your account" if unbranded else f"your {app} account"
        g = randGreeting()
        neg = didNot()
        s = i % 5
        if s == 0:
            add(legit, "Password reset request",
                f"{g}we received a request to reset your password for {acctLabel}. If you {neg} ask for this reset, you can safely ignore this email.", app, dom)
        elif s == 1:
            add(legit, "Password updated notice",
                f"{g}the password for {acctLabel} was changed on {randDate()} from {RNG.choice(DEVICES)}. Contact support only if you {neg} change it.", app, dom)
        elif s == 2:
            add(legit, "Email preferences saved",
                f"{g}your notification preferences on {acctLabel} were updated. No further action is required.", app, dom)
        elif s == 3:
            add(legit, "Passkey saved successfully",
                f"{g}a new passkey was added to {acctLabel} on {randDate()}. Manage your login methods inside account settings.", app, dom)
        else:
            add(legit, "Reset password confirmation",
                f"{g}someone started a request to reset your password on {acctLabel}. If you {neg} request this change, nothing has changed and you can ignore it.", app, dom)

    for i in range(58):
        unbranded = (i % 6 == 0)
        app, dom = ("", "") if unbranded else chooseBrand(TECH_BRANDS, False)
        acctLabel = "your account" if unbranded else f"your {app} account"
        g = randGreeting()
        neg = didNot()
        cta = phishCallToAction(app)
        p = i % 5
        if p == 0:
            add(phish, "Password migration due",
                f"{g}new rules require updating {acctLabel} passwords today. Submit your old password, new password, and email address now: {cta}.", app, dom)
        elif p == 1:
            add(phish, "Password expires in 2 hours",
                f"{g}keep your existing password for {acctLabel} by confirming it within 2 hours or access will be deactivated: {cta}.", app, dom)
        elif p == 2:
            add(phish, "Stop password hijack now",
                f"{g}a reset request was filed by a stranger on {acctLabel}. If you {neg} approve it, cancel with your password and SMS code: {cta}.", app, dom)
        elif p == 3:
            add(phish, "Confirm password by reply",
                f"{g}your profile failed verification on {acctLabel}. Reply with your email, full name, and current password to unlock it today.", app, dom)
        else:
            add(phish, "Reset security pin now",
                f"{g}to protect files in {acctLabel}, confirm your current password, recovery email password, and PIN right away: {cta}.", app, dom)

    # Category 6: Subscriptions, auto-renewals & billing statements (62 legit + 58 phish)
    for i in range(62):
        app, dom = chooseBrand(TECH_BRANDS, True)
        money = randMoney(4.99, 49.99)
        ref = randRef()
        g = randGreeting()
        s = i % 5
        if s == 0:
            add(legit, f"Your {app} receipt {ref}",
                f"{g}your monthly {app} payment of {money} went through on {randDate()}. To manage subscriptions or {billingTarget()}, {settingsTarget(dom)}.", app, dom)
        elif s == 1:
            add(legit, f"{app} auto-renewal reminder",
                f"{g}your {app} plan renews automatically on {randDate()} for {randMoney(29, 199)}. No action is needed to keep your account active.", app, dom)
        elif s == 2:
            add(legit, f"Receipt from {app}",
                f"{g}invoice {ref} totaling {money} was paid on {randDate()}. To view invoices or update {billingTarget()}, {settingsTarget(dom)}.", app, dom)
        elif s == 3:
            add(legit, f"{app} plan canceled",
                f"{g}auto-renewal is turned off for your account on {app}. You keep access through the current billing cycle.", app, dom)
        else:
            add(legit, f"{app} trial ending soon",
                f"{g}your free trial on {app} switches to {money} per month on {randDate()}. To manage your subscription or {billingTarget()}, {settingsTarget(dom)}.", app, dom)

    for i in range(58):
        app, dom = chooseBrand(TECH_BRANDS, False)
        money = randMoney(4.99, 49.99)
        ref = randRef()
        g = randGreeting()
        cta = phishCallToAction(app)
        p = i % 5
        if p == 0:
            add(phish, f"{app} payment declined shutoff",
                f"{g}final warning: your {app} billing failed for {money}. Re-enter your card number, expiration, and CVV tonight to avoid deletion: {cta}.", app, dom)
        elif p == 1:
            add(phish, f"Unexpected {randMoney(299, 799)} {app} renewal",
                f"{g}you authorized {randMoney(299, 799)} for {app} annual coverage. Dispute and cancel it by entering your bank login immediately: {cta}.", app, dom)
        elif p == 2:
            add(phish, f"Overdue {app} invoice penalty",
                f"{g}invoice {ref} is past due and incurring late fees. Verify payment credentials and banking passcode right now: {cta}.", app, dom)
        elif p == 3:
            add(phish, f"{app} billing hold verify PIN",
                f"{g}release the freeze on your {app} membership by submitting card digits, billing PIN, and account password: {cta}.", app, dom)
        else:
            add(phish, f"Refund {app} duplicate payment",
                f"{g}reply with your debit card number, CVV, and {app} password so we can refund the duplicate {money} charge immediately.", app, dom)

    # Category 7: Developer / cloud / SaaS notices (62 legit + 58 phish)
    for i in range(62):
        app, dom = chooseBrand(TECH_BRANDS, True)
        g = randGreeting()
        neg = didNot()
        s = i % 5
        if s == 0:
            add(legit, f"Access token added to {app}",
                f"{g}a new personal access token was added to your account on {app}. If you {neg} create it, review security settings on {dom}.", app, dom)
        elif s == 1:
            add(legit, f"SSH key saved on {app}",
                f"{g}a new SSH public key was registered on {randDate()}. Manage your keys directly in {app} settings.", app, dom)
        elif s == 2:
            add(legit, f"{app} monthly usage report",
                f"{g}your workspace used {RNG.randint(10, 82)}% of its included quota this month ({randMoney(0, 39)}). Open {dom} for charts.", app, dom)
        elif s == 3:
            add(legit, f"OAuth app connected on {app}",
                f"{g}you authorized a calendar integration on your account at {app}. Revoke unused permissions anytime at {dom}.", app, dom)
        else:
            add(legit, f"{app} domain renewal notice",
                f"{g}your registered domain renews automatically on {randDate()}. Manage your billing preferences in the admin console.", app, dom)

    for i in range(58):
        app, dom = chooseBrand(TECH_BRANDS, False)
        g = randGreeting()
        cta = phishCallToAction(app)
        p = i % 5
        if p == 0:
            add(phish, f"{app} repo suspended verify key",
                f"{g}your repositories on {app} were suspended. Paste your SSH private key and account password within 2 hours: {cta}.", app, dom)
        elif p == 1:
            add(phish, f"{app} overage bill pay crypto",
                f"{g}emergency bill of {randMoney(800, 4200)} is due on {app}. Send credit card digits or crypto transfer right now: {cta}.", app, dom)
        elif p == 2:
            add(phish, f"{app} admin breach reset now",
                f"{g}authenticate your {app} admin password and 2FA seed phrase immediately or workspace files will be wiped: {cta}.", app, dom)
        elif p == 3:
            add(phish, f"{app} API token leak reply",
                f"{g}reply with your admin login password and recovery token so engineers can rotate keys and unlock your {app} org.", app, dom)
        else:
            add(phish, f"{app} SSL expired urgent",
                f"{g}your domain certificate expired today. Submit registrar login credentials and payment card details immediately: {cta}.", app, dom)

    # Category 8: Payment & P2P receipts (62 legit + 58 phish)
    for i in range(62):
        app, dom = chooseBrand(PAYMENT_BRANDS, True)[:2]
        money = randMoney(10, 340)
        person = RNG.choice(FIRST_NAMES)
        ref = randRef()
        g = randGreeting()
        lp = loginPhrase()
        s = i % 5
        if s == 0:
            add(legit, f"Payment sent via {app}",
                f"{g}you paid {money} to {person} ({ref}). Use {lp} to check your account history on {app} or visit our Help Center.", app, dom)
        elif s == 1:
            add(legit, f"{person} sent you {money}",
                f"{g}you received {money} on your {app} account (ref {ref}). Funds are available in your balance now.", app, dom)
        elif s == 2:
            add(legit, f"{app} transfer completed",
                f"{g}transfer {ref} for {money} settled on {randDate()}. View receipt details inside your account at {dom}.", app, dom)
        elif s == 3:
            add(legit, f"{app} recurring payment sent",
                f"{g}your scheduled {money} payment to {person} processed normally. No action is needed.", app, dom)
        else:
            add(legit, f"{app} payment canceled",
                f"{g}pending request {ref} ({money}) was canceled as requested. Your account balance was not charged.", app, dom)

    for i in range(58):
        app, dom = chooseBrand(PAYMENT_BRANDS, False)[:2]
        money = randMoney(10, 340)
        ref = randRef()
        g = randGreeting()
        cta = phishCallToAction(app)
        p = i % 5
        if p == 0:
            add(phish, f"{app} transfer {randMoney(400, 1900)} held",
                f"{g}funds are frozen awaiting verification. Confirm your routing number, banking password, and SSN within 24 hours: {cta}.", app, dom)
        elif p == 1:
            add(phish, f"Overpayment refund via gift card",
                f"{g}I accidentally sent extra money on {app}. Buy four $100 gift cards and send me the codes ASAP so the transfer clears.", app, dom)
        elif p == 2:
            add(phish, f"{app} chargeback filed",
                f"{g}a dispute opened on {ref} ({money}). Submit your login credentials and photo ID right now or lose the balance: {cta}.", app, dom)
        elif p == 3:
            add(phish, f"{app} wire release needed",
                f"{g}urgent wire approval required today. Enter your {app} password, PIN, and 2FA code immediately: {cta}.", app, dom)
        else:
            add(phish, f"Unlock {app} payout by reply",
                f"{g}reply with your bank account number, routing digits, and {app} password to release pending payout {ref}.", app, dom)

    # Category 9: Utilities, healthcare, insurance & telecom (62 legit + 58 phish)
    for i in range(62):
        org, dom = chooseBrand(UTILITY_BRANDS, True)
        money = randMoney(35, 290)
        ref = randRef()
        g = randGreeting()
        s = i % 4
        if s == 0:
            add(legit, f"{org} monthly bill ready",
                f"{g}your statement of {money} is due {randDate()} (acct {ref}). Auto-pay members need no action. Open {dom} to manage your account.", org, dom)
        elif s == 1:
            add(legit, f"{org} payment received",
                f"{g}thanks for paying {money} on {randDate()} for account {ref}. Keep this email as your receipt.", org, dom)
        elif s == 2:
            add(legit, f"{org} appointment reminder",
                f"{g}reminder for your upcoming visit on {randDate()}. Reschedule directly inside the {org} portal at {dom}.", org, dom)
        else:
            add(legit, f"{org} renewal packet ready",
                f"{g}your coverage documents for {ref} are ready to view inside {dom}. No payment is due today.", org, dom)

    for i in range(58):
        org, dom = chooseBrand(UTILITY_BRANDS, False)
        money = randMoney(35, 290)
        g = randGreeting()
        cta = phishCallToAction(org)
        p = i % 4
        if p == 0:
            add(phish, f"{org} shutoff in 3 hours",
                f"{g}service will disconnect today for unpaid {money}. Pay using prepaid gift cards or enter debit card PIN now: {cta}.", org, dom)
        elif p == 1:
            add(phish, f"{org} tax refund deposit",
                f"{g}you are owed {randMoney(450, 2100)}. Submit SSN, bank routing number, and banking password today: {cta}.", org, dom)
        elif p == 2:
            add(phish, f"{org} policy canceled fine",
                f"{g}coverage lapsed immediately. Restore it by submitting card digits, CVV, and account login: {cta}.", org, dom)
        else:
            add(phish, f"Overdue {org} fee legal action",
                f"{g}settle overdue balance {money} via wire transfer or reply with card details before 5 PM to avoid penalties.", org, dom)

    # Category 10: Travel & booking confirmations (62 legit + 58 phish)
    for i in range(62):
        org, dom = chooseBrand(TRAVEL_BRANDS, True)
        ref = randRef()
        g = randGreeting()
        s = i % 4
        if s == 0:
            add(legit, f"{org} booking {ref} confirmed",
                f"{g}your trip for {randDate()} is confirmed ({randMoney(85, 590)}). Open your account on {dom} to manage your itinerary.", org, dom)
        elif s == 1:
            add(legit, f"{org} check-in open",
                f"{g}reservation {ref} starts tomorrow. Check in using the official {org} app or {dom}.", org, dom)
        elif s == 2:
            add(legit, f"{org} gate update {ref}",
                f"{g}minor schedule change on your {randDate()} booking. Open the {org} app for live times.", org, dom)
        else:
            add(legit, f"{org} trip receipt {ref}",
                f"{g}thanks for riding with {org}. Your fare receipt ({randMoney(14, 92)}) is saved inside your account history.", org, dom)

    for i in range(58):
        org, dom = chooseBrand(TRAVEL_BRANDS, False)
        ref = randRef()
        g = randGreeting()
        cta = phishCallToAction(org)
        p = i % 4
        if p == 0:
            add(phish, f"{org} booking canceled now",
                f"{g}trip {ref} expires in 2 hours unless you re-enter credit card number, CVV, and password: {cta}.", org, dom)
        elif p == 1:
            add(phish, f"{org} $600 flight voucher",
                f"{g}claim delayed trip refund by confirming your banking login credentials and routing number tonight: {cta}.", org, dom)
        elif p == 2:
            add(phish, f"{org} ID check mandatory",
                f"{g}upload passport number, SSN, and account password immediately or ticket {ref} is terminated: {cta}.", org, dom)
        else:
            add(phish, f"Pay {org} fee via reply",
                f"{g}reply with your debit card number, expiration date, and PIN to keep reservation {ref} active.", org, dom)

    # Category 11: Workplace HR / payroll / IT notices (62 legit + 58 phish)
    for i in range(62):
        org, dom = chooseBrand(TECH_BRANDS, True)
        g = randGreeting()
        s = i % 4
        if s == 0:
            add(legit, "Paystub posted in HR portal",
                f"{g}your pay statement for period ending {randDate()} is live on the intranet. No reply needed.", org, dom)
        elif s == 1:
            add(legit, "Weekend maintenance notice",
                f"{g}internal apps patch Saturday 1 AM to 3 AM. Expect a fresh login prompt afterward.", org, dom)
        elif s == 2:
            add(legit, "Benefits enrollment reminder",
                f"{g}open enrollment closes {randDate()}. Open your account in the HR portal to manage your benefits; keep current plan with no action.", org, dom)
        else:
            add(legit, "Expense report approved",
                f"{g}your reimbursement ({randMoney(45, 420)}) was approved and joins the next scheduled payroll run.", org, dom)

    for i in range(58):
        org, dom = chooseBrand(TECH_BRANDS, False)
        g = randGreeting()
        cta = phishCallToAction(org)
        p = i % 4
        if p == 0:
            add(phish, "Direct deposit password check",
                f"{g}payroll failed verification. Enter your employee password and bank routing digits within 12 hours or paycheck is delayed: {cta}.", org, dom)
        elif p == 1:
            add(phish, "Urgent executive gift card ask",
                f"{g}I am stuck in a meeting. Buy five $100 gift cards right away and email me photos of the codes ASAP.", org, dom)
        elif p == 2:
            add(phish, "Mailbox full verify login",
                f"{g}work email hit 99% quota and incoming mail stopped. Enter your password and MFA code immediately: {cta}.", org, dom)
        else:
            add(phish, "Overdue vendor wire transfer",
                f"{g}pay attached invoice urgently by wire transfer to updated routing details today and reply with confirmation.", org, dom)

    # Category 12: Newsletters / privacy updates / account-settings notices (62 legit + 58 phish)
    for i in range(62):
        app, dom = chooseBrand(TECH_BRANDS, True)
        g = randGreeting()
        s = i % 4
        if s == 0:
            add(legit, f"Monthly tips from {app}",
                f"{g}here are three quick shortcuts added in {app} this month. Manage your email preferences anytime at {dom}.", app, dom)
        elif s == 1:
            add(legit, f"{app} privacy policy update",
                f"{g}we updated our privacy documentation effective {randDate()}. No action or password change is needed.", app, dom)
        elif s == 2:
            add(legit, f"Weekly digest from {app}",
                f"{g}you have {RNG.randint(2, 9)} saved items and {RNG.randint(1, 5)} comments waiting in your account on {app}.", app, dom)
        else:
            add(legit, f"Community recap on {app}",
                f"{g}top highlights from teams using {app} this week. Open {dom} whenever convenient to read more.", app, dom)

    for i in range(58):
        app, dom = chooseBrand(TECH_BRANDS, False)
        g = randGreeting()
        cta = phishCallToAction(app)
        p = i % 4
        if p == 0:
            add(phish, f"Confirm {app} email or close",
                f"{g}verify your email password within 24 hours to prevent immediate account closure: {cta}.", app, dom)
        elif p == 1:
            add(phish, f"$250 {app} survey payout",
                f"{g}take a quick survey for $250 instant cash. Enter your {app} password and debit card digits: {cta}.", app, dom)
        elif p == 2:
            add(phish, f"Urgent {app} privacy consent",
                f"{g}failure to confirm login credentials tonight deletes all saved {app} history and billing records: {cta}.", app, dom)
        else:
            add(phish, f"Claim {app} loyalty credit",
                f"{g}reply with your username, current password, and phone code to activate your $150 {app} reward credit.", app, dom)

    # Category 13: Marketing, streaming & app onboarding promos (62 legit + 58 phish)
    promoFeatures = [
        ("ad-free listening across every device", "explore new mixes"),
        ("offline downloads for your commute", "save albums offline"),
        ("shared family plans with separate profiles", "invite household members"),
        ("smart project templates for your team", "try the workspace templates"),
        ("cloud backup for photos and documents", "turn on auto sync"),
        ("background play and uninterrupted streaming", "open the app to start"),
        ("custom voice rooms and community events", "launch your server hub"),
        ("faster search across notes and shared files", "browse new tools"),
        ("ad-free music, podcasts, and offline downloads", "start listening ad-free"),
        ("easy playlist and library importing from other apps", "import your favorite playlists"),
        ("one-click contact, note, and bookmark imports", "import your saved collections"),
        ("personalized daily mixes and uninterrupted playback", "explore new mixes in the app"),
    ]
    for i in range(76):
        app, dom = chooseBrand(PROMO_BRANDS, True)
        feat, verb = RNG.choice(promoFeatures)
        g = randGreeting()
        promoFooter = (
            RNG.choice([" Privacy Policy.", " Privacy Policy. Unsubscribe.", " Help Center | Privacy Policy."])
            if RNG.random() < 0.40 else ""
        )
        s = i % 7
        if s == 0:
            add(legit, f"Get more from {app} this month",
                f"{g}no favorite left behind. Enjoy {feat} and start instantly in the {app} app. Visit {dom} anytime to manage preferences.{promoFooter}", app, dom)
        elif s == 1:
            add(legit, f"New features ready in {app}",
                f"{g}curated collections are waiting for you. Bring your library over and {verb} without starting from scratch.{promoFooter}", app, dom)
        elif s == 2:
            add(legit, f"Welcome to {app} membership",
                f"{g}thanks for trying {app}. Discover {feat} on mobile, web, and desktop whenever you are ready.{promoFooter}", app, dom)
        elif s == 3:
            add(legit, f"Bring everything into {app}",
                f"{g}switching takes less than a minute. Move saved favorites into {app} and enjoy {feat}. No payment change needed.{promoFooter}", app, dom)
        elif s == 4:
            add(legit, f"Weekend spotlight on {app}",
                f"{g}see what members are enjoying on {app} this week. Open {dom} to browse picks or unsubscribe anytime.{promoFooter}", app, dom)
        elif s == 5:
            add(legit, f"Import your favorites to {app}",
                f"{g}bring your saved items over and enjoy {feat}. {verb.capitalize()} in the {app} app without starting over.{promoFooter}", app, dom)
        else:
            add(legit, f"Listen and explore ad-free on {app}",
                f"{g}ready for {feat}? Open {dom} or the {app} app to try it today.{promoFooter}", app, dom)

    for i in range(64):
        app, dom = chooseBrand(PROMO_BRANDS, False)
        g = randGreeting()
        cta = phishCallToAction(app)
        p = i % 4
        if p == 0:
            add(phish, f"Free lifetime {app} claim now",
                f"{g}your account qualified for a free 3-year {app} plan. Confirm your login password and credit card details within 24 hours: {cta}.", app, dom)
        elif p == 1:
            add(phish, f"{app} promo reward requires PIN",
                f"{g}unlock your $200 {app} bonus membership by entering your email password, billing card CVV, and phone verification code: {cta}.", app, dom)
        elif p == 2:
            add(phish, f"{app} streaming bonus suspended",
                f"{g}your free {app} trial expired with an unpaid $199 fee. Reply with your password and card number immediately to avoid penalties.", app, dom)
        else:
            add(phish, f"Activate {app} member gift card",
                f"{g}send your {app} username, current password, and 2FA code to claim your complimentary family subscription gift: {cta}.", app, dom)

    # Category 14: Third-party checkout & creator/app store receipts (62 legit + 58 phish)
    storeProjects = [
        "Indie Studio Shop", "Creator Plugins", "Modding Hub", "Digital Goods Co",
        "Pixel Assets", "Cloud Themes", "Sound Lab Store", "Starter Kit Pro",
        "Arcade Server Pack", "Toolkit Shop", "Design Pack Studio", "Builder Marketplace",
    ]
    for i in range(62):
        vendor, dom = chooseBrand(CHECKOUT_BRANDS, True)
        proj = RNG.choice(storeProjects)
        money = randMoney(3.99, 149.00)
        oid = randRef()
        g = randGreeting()
        s = i % 5
        if s == 0:
            add(legit, f"Payment complete on {proj}",
                f"{g}thank you for your order through {vendor}. Order {oid} totaled {money}. Keep this receipt for your records or view details at {dom}.", vendor, dom)
        elif s == 1:
            add(legit, f"Your receipt from {vendor} order {oid}",
                f"{g}order ID {oid} at {proj} ({money}) was processed successfully. To manage subscriptions or {billingTarget()}, {settingsTarget(dom)}.", vendor, dom)
        elif s == 2:
            add(legit, f"{vendor} subscription renewal receipt",
                f"{g}your recurring plan from {proj} renewed for {money} on {randDate()} (invoice {oid}). To manage renewals or {billingTarget()}, {settingsTarget(dom)}.", vendor, dom)
        elif s == 3:
            add(legit, f"Download ready from {proj}",
                f"{g}your checkout via {vendor} succeeded ({money}, ref {oid}). Access your digital items inside your account dashboard at {dom}.", vendor, dom)
        else:
            add(legit, f"{vendor} refund confirmation {oid}",
                f"{g}your refund of {money} from {proj} is processed back to your card. Expect settlement within 3 to 7 business days.", vendor, dom)

    for i in range(58):
        vendor, dom = chooseBrand(CHECKOUT_BRANDS, False)
        proj = RNG.choice(storeProjects)
        money = randMoney(79.00, 899.00)
        oid = randRef()
        g = randGreeting()
        cta = phishCallToAction(vendor)
        p = i % 4
        if p == 0:
            add(phish, f"Unauthorized {vendor} charge {oid}",
                f"{g}a payment of {money} to {proj} is pending on {vendor}. Cancel now by submitting your login password, card CVV, and SMS code: {cta}.", vendor, dom)
        elif p == 1:
            add(phish, f"{vendor} merchant payout frozen",
                f"{g}your {vendor} checkout balance is locked. Verify bank routing number, SSN, and account password within 12 hours: {cta}.", vendor, dom)
        elif p == 2:
            add(phish, f"Dispute refund required on {vendor}",
                f"{g}reply with your {vendor} password, debit card PIN, and full card digits to stop automatic chargeback withdrawal of {money}.", vendor, dom)
        else:
            add(phish, f"Urgent {vendor} billing verification",
                f"{g}your {vendor} account shuts down tonight due to failed invoice {oid}. Re-enter credit card and banking login immediately: {cta}.", vendor, dom)

    # Category 15: Social, developer & newsletter digests (62 legit + 58 phish)
    topics = [
        "release notes and bug fixes", "community showcase threads",
        "trending open-source repos", "team project updates",
        "product roadmap highlights", "saved bookmark summaries",
        "upcoming webinar recordings", "monthly engineering tips",
    ]
    for i in range(62):
        app, dom = chooseBrand(TECH_BRANDS, True)
        topic = RNG.choice(topics)
        g = randGreeting()
        s = i % 4
        if s == 0:
            add(legit, f"Weekly {app} digest",
                f"{g}catch up on {topic} from this week on {app}. Open {dom} to read full updates or adjust digest frequency.", app, dom)
        elif s == 1:
            add(legit, f"{app} product changelog",
                f"{g}we shipped performance updates and {topic} in {app} on {randDate()}. No account action is needed.", app, dom)
        elif s == 2:
            add(legit, f"New highlights in {app}",
                f"{g}you have {RNG.randint(3, 14)} new mentions and {topic} waiting inside your {app} feed.", app, dom)
        else:
            add(legit, f"Community recap from {app}",
                f"{g}thanks for being part of {app}. Here are top posts covering {topic}. Manage preferences anytime at {dom}.", app, dom)

    for i in range(58):
        app, dom = chooseBrand(TECH_BRANDS, False)
        g = randGreeting()
        cta = phishCallToAction(app)
        p = i % 4
        if p == 0:
            add(phish, f"{app} digest access revoked",
                f"{g}your {app} membership was flagged for removal. Verify your current password and recovery code immediately to keep access: {cta}.", app, dom)
        elif p == 1:
            add(phish, f"Action needed on {app} mention",
                f"{g}you were tagged in an urgent compliance report on {app}. Sign in with your email password and MFA digits now: {cta}.", app, dom)
        elif p == 2:
            add(phish, f"{app} community payout prize",
                f"{g}top contributors won $500 cash. Send your bank routing number, account password, and SSN by reply or {cta}.", app, dom)
        else:
            add(phish, f"Verify {app} profile ownership",
                f"{g}impersonation reports threaten permanent deletion of your {app} profile within 6 hours. Confirm login credentials: {cta}.", app, dom)

    return legit, phish


def main():
    legit, phish = buildCategories()

    def dedupe(rows):
        seen = set()
        kept = []
        for row in rows:
            if row["body"] not in seen:
                seen.add(row["body"])
                kept.append(row)
        return kept

    legit = dedupe(legit)
    phish = dedupe(phish)

    legitPath = os.path.join(DATA_DIR, "legitimate_transactional.json")
    phishPath = os.path.join(DATA_DIR, "phishing_transactional.json")

    with open(legitPath, "w", encoding="utf-8") as f:
        json.dump(legit, f, indent=1)
    with open(phishPath, "w", encoding="utf-8") as f:
        json.dump(phish, f, indent=1)

    os.makedirs(HARNESS_DATA_DIR, exist_ok=True)
    shutil.copy2(legitPath, os.path.join(HARNESS_DATA_DIR, "legitimate_transactional.json"))
    shutil.copy2(phishPath, os.path.join(HARNESS_DATA_DIR, "phishing_transactional.json"))

    print(f"Generated legitimate_transactional.json: {len(legit)}")
    print(f"Generated phishing_transactional.json:   {len(phish)}")


if __name__ == "__main__":
    main()
