import base64
import importlib.util
import json
import os
import sys
import numpy as np
import pytest
import onnxruntime as ort
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from transformers import AutoTokenizer

HARNESS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT_DIR = os.path.abspath(os.path.join(HARNESS_DIR, ".."))
sys.path.insert(0, os.path.join(HARNESS_DIR, "src"))


def loadModule(name, filePath):
    spec = importlib.util.spec_from_file_location(name, filePath)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


clean2 = loadModule("clean2", os.path.join(ROOT_DIR, "data-sets", "tools", "clean2.py"))
splitMod = loadModule("split_mod", os.path.join(HARNESS_DIR, "src", "split.py"))
calibrateMod = loadModule("calibrate_mod", os.path.join(HARNESS_DIR, "src", "calibrate.py"))
bloomMod = loadModule("bloom_mod", os.path.join(HARNESS_DIR, "src", "build-threat-bloom.py"))


def runOnnxLogits(session, inputNames, encoded):
    ortInputs = {
        "input_ids": encoded["input_ids"].astype(np.int64),
        "attention_mask": encoded["attention_mask"].astype(np.int64),
    }
    if "token_type_ids" in inputNames:
        tokenTypes = encoded.get("token_type_ids")
        ortInputs["token_type_ids"] = (
            tokenTypes.astype(np.int64) if tokenTypes is not None
            else np.zeros_like(ortInputs["input_ids"], dtype=np.int64)
        )
    return session.run(["logits"], ortInputs)[0]


def test_cleaner_strips_html_css_entities_emails_and_symbols():
    raw = "<style>body{font-size:12px}</style><p>Hello&nbsp;TEAM! Contact dev@monkey.org #42</p>"
    assert clean2.cleaner(raw) == "body hello team contact 42"


def test_stratified_group_split_keeps_near_duplicates_together():
    emails = []
    baseBody = (
        "quarterly revenue projections summary attached for finance review meeting "
        "please examine regional performance margins and send feedback before friday afternoon"
    )
    for group in ["human", "ai"]:
        for label in [0, 1]:
            for idx in range(10):
                if idx < 2:
                    greeting = "hi team " if idx == 0 else "good morning everyone "
                    text = f"{greeting}{group} {label} {baseBody}"
                else:
                    text = f"unique topic {group} {label} item{idx} delta{idx*7} alpha{idx*3} omega{idx*11}"
                emails.append({"text": text, "label": label, "group": group})

    trainEmails, valEmails, testEmails, stats = splitMod.stratifiedGroupSplit(
        emails, seed=42, simThreshold=0.80
    )
    assert len(trainEmails) + len(valEmails) + len(testEmails) == len(emails)
    assert stats["multiClusters"] >= 1
    assert splitMod.countLeaks(trainEmails, valEmails, simThreshold=0.80)["cosineLeaks"] == 0
    assert splitMod.countLeaks(trainEmails, testEmails, simThreshold=0.80)["cosineLeaks"] == 0


def test_fit_temperature_and_pick_thresholds():
    rng = np.random.default_rng(42)
    labels = np.array([0] * 100 + [1] * 100, dtype=np.int64)
    logits = np.zeros((200, 2), dtype=np.float64)
    for idx, label in enumerate(labels):
        score = rng.normal(3.5, 2.0) if label == 1 else rng.normal(-3.5, 2.0)
        logits[idx] = [-score, score]

    rawNll = calibrateMod.computeNll(logits, labels, temperature=1.0)
    temp = calibrateMod.fitTemperature(logits, labels)
    calNll = calibrateMod.computeNll(logits, labels, temperature=temp)
    assert 0.2 <= temp <= 10.0
    assert calNll <= rawNll + 1e-6

    calProbs = calibrateMod.softmaxLogits(logits, temperature=temp)[:, 1]
    susp, phish = calibrateMod.pickThresholds(calProbs, labels)
    assert 0.20 <= susp < phish <= 0.85


def test_calibration_json_and_quantized_onnx_inference():
    calPath = os.path.join(HARNESS_DIR, "calibration.json")
    extCalPath = os.path.join(ROOT_DIR, "extension", "data", "calibration.json")
    assert os.path.exists(calPath) and os.path.exists(extCalPath)

    with open(calPath, "r", encoding="utf-8") as f:
        cal = json.load(f)
    assert 0.2 <= cal["temperature"] <= 10.0
    assert 0.20 <= cal["suspiciousThreshold"] < cal["phishingThreshold"] <= 0.85
    assert cal["maxLength"] == 256

    modelDir = os.path.join(ROOT_DIR, "extension", "model-chrome")
    onnxPath = os.path.join(modelDir, "onnx", "model_quantized.onnx")
    assert os.path.exists(onnxPath)
    assert not os.path.exists(os.path.join(modelDir, "onnx", "model.onnx"))

    tokenizer = AutoTokenizer.from_pretrained(modelDir)
    session = ort.InferenceSession(onnxPath, providers=["CPUExecutionProvider"])
    inputNames = {inp.name for inp in session.get_inputs()}
    encoded = tokenizer("urgent verify your account password now", return_tensors="np")
    logits = runOnnxLogits(session, inputNames, encoded)
    assert logits.shape == (1, 2)
    assert np.all(np.isfinite(logits))


def test_threat_bloom_contains_blacklist_and_excludes_official_domains():
    bloomPath = os.path.join(ROOT_DIR, "extension", "data", "threat-bloom.json")
    assert os.path.exists(bloomPath)
    with open(bloomPath, "r", encoding="utf-8") as f:
        bloom = json.load(f)
    rawBits = base64.b64decode(bloom["bitsetBase64"])

    def contains(domain):
        h1 = bloomMod.fnv1a32(domain)
        h2 = bloomMod.djb2_32(domain) or 1
        for i in range(bloom["numHashes"]):
            bitIdx = ((h1 + i * h2) & 0xFFFFFFFF) % bloom["numBits"]
            if (rawBits[bitIdx >> 3] & (1 << (bitIdx & 7))) == 0:
                return False
        return True

    assert contains("securinotice.start.page")
    assert contains("allegro.iqprzedmiot31413413.sbs")
    assert not contains("youtube.com")
    assert not contains("tebex.io")
    assert not contains("53.com")
    assert not contains("google.com")


def regression_samples():
    legitSamples = [
        ("Steam Purchase Receipt", "Thank you for your Steam purchase! Account name: player1. Total: $19.99. Sign in to your Steam account to view your purchase history or manage your library."),
        ("Steam Guard Code", "Dear user, Here is the Steam Guard code you need to login to account player1: X8K9P. If you did not attempt to sign in, please change your Steam password."),
        ("Fifth Third Bank Alert", "Fifth Third Bank Card Alert: A purchase of $42.18 was authorized on your debit card ending in 1234. If you do not recognize this purchase, please contact Customer Service immediately by calling 1-800-972-3030. Log in to 53.com to view your statement."),
        ("Chase Credit Card Alert", "You made a $25.00 transaction with TARGET on your Chase Freedom card. If you did not authorize this charge, call the number on the back of your card or sign in to chase.com."),
        ("Amazon Order Confirmation", "Hello, Thank you for shopping with us. Your order #112-4938291 has shipped. Sign in to Your Account to track your package or manage your payment settings."),
        ("Google Security Alert", "New sign-in on Windows. Your Google Account was just signed in to from a new Windows device. Check activity in your Google Account settings if this wasn't you."),
        ("GitHub 2FA Notice", "A new personal access token was added to your GitHub account. If you did not authorize this change, review your security settings on github.com."),
        ("PayPal Receipt", "You sent a payment of $15.00 USD to Coffee Shop LLC. Log in to your PayPal account to view transaction details. If you have questions, visit our Help Center."),
        ("Apple Receipt", "Your receipt from Apple. Order ID ML8392. Subscription renewal $9.99/month. To manage subscriptions or billing information, go to account settings."),
        ("Netflix Billing", "Hi, your monthly Netflix membership payment of $15.49 was processed successfully. Visit your Account page anytime to view your billing history."),
        ("Password Reset Requested", "We received a request to reset your password for your Spotify account. If you did not request this, you can safely ignore this email."),
        ("Microsoft Monthly Statement", "Your Microsoft 365 subscription will automatically renew on January 15. No action is needed. Sign in to account.microsoft.com to update payment options."),
        ("YouTube Music Promo", "Import playlists and listen ad-free on YouTube Music Premium. No playlist left behind. Curated your playlists and don't want to start over? Import your favorite playlists to the YouTube Music app and start listening instantly."),
        ("Tebex Payment Receipt", "Payment complete on XR Development. Thank you for your purchase through Tebex. Transaction ID tbx-482910 for $14.99 USD is complete. Visit tebex.io to view your order receipt."),
        ("Stripe SaaS Receipt", "Your receipt from Acme Hosting via Stripe. Invoice #INV-8841 paid $29.00 USD on December 18. View your billing history in your dashboard."),
        ("Newsletter Digest", "This week in DevDigest: 4 articles on WebAssembly speed, release notes for Node 22, and community project showcases. Read online or unsubscribe anytime."),
    ]

    phishSamples = [
        ("Gift Card BEC", "Hello, this is Devin from Microsoft. I need you to buy me 4, $100 gift cards and send me the codes ASAP"),
        ("Password Ask", "Someone may have logged into your account, please send me your email and password as soon as possible!"),
        ("Bank Phish Link", "URGENT: Your Fifth Third Bank account has been locked due to suspicious activity! Click here immediately to verify your identity and confirm your password: http://53-secure-verify.sbs/login"),
        ("Steam Phish", "Your Steam account will be permanently suspended within 24 hours unless you verify your credentials at https://steam-support-verify.top/account"),
        ("Fake Invoice Wire", "Attached is the overdue invoice #99182. Please send a wire transfer today to our updated bank routing details immediately to avoid service interruption."),
        ("HR Payroll Phish", "Action Required: Confirm your direct deposit login credentials within 12 hours or your next paycheck will be delayed. Log in at http://payroll-update.click"),
        ("Fake YouTube Promo", "Congratulations! Claim your free 3-year YouTube Premium reward now by submitting your Google password and credit card details within 24 hours at http://yt-free-claim.sbs"),
        ("Fake Tebex Dispute", "Unauthorized Tebex charge of $499.00 detected! Reply with your Tebex login password, debit card PIN, and SMS code right now to cancel this transaction."),
    ]

    return legitSamples, phishSamples


def test_regression_samples_are_distinct_from_training_data():
    if not os.path.isfile(os.path.join(HARNESS_DIR, "training-data", "train.json")):
        pytest.skip("Requires the local training split from src/split.py")
    legitSamples, phishSamples = regression_samples()
    with open(os.path.join(HARNESS_DIR, "training-data", "train.json"), "r", encoding="utf-8") as f:
        trainTexts = [row["text"] for row in json.load(f)]
    probeEntries = legitSamples + phishSamples
    probeCleaned = [clean2.cleaner(text) for _, text in probeEntries]
    vec = TfidfVectorizer(max_features=10000, ngram_range=(1, 2))
    vec.fit(trainTexts + probeCleaned)
    maxSims = cosine_similarity(vec.transform(probeCleaned), vec.transform(trainTexts)).max(axis=1)
    print(f"\n[Anti-leakage check] max TF-IDF cosine similarity of 24 probes vs train.json: {float(maxSims.max()):.3f}")
    for (name, _), simVal in zip(probeEntries, maxSims):
        assert simVal < 0.80, f"Probe '{name}' is too close to train.json (cosine={simVal:.3f})"


def test_real_world_transactional_and_ood_regression_24_probes():
    modelDir = os.path.join(ROOT_DIR, "extension", "model-chrome")
    onnxPath = os.path.join(modelDir, "onnx", "model_quantized.onnx")
    calPath = os.path.join(ROOT_DIR, "extension", "data", "calibration.json")

    with open(calPath, "r", encoding="utf-8") as f:
        cal = json.load(f)

    tokenizer = AutoTokenizer.from_pretrained(modelDir)
    session = ort.InferenceSession(onnxPath, providers=["CPUExecutionProvider"])
    inputNames = {inp.name for inp in session.get_inputs()}
    phishThreshold = cal["phishingThreshold"]
    temperature = cal["temperature"]

    def scoreEmail(raw):
        cleaned = clean2.cleaner(raw)
        encoded = tokenizer(cleaned, truncation=True, max_length=cal["maxLength"], return_tensors="np")
        logits = runOnnxLogits(session, inputNames, encoded)[0]
        scaled = logits / float(temperature)
        expVals = np.exp(scaled - np.max(scaled))
        return float((expVals / np.sum(expVals))[1])

    legitSamples, phishSamples = regression_samples()
    print(f"[Threshold: phishing>={phishThreshold:.2f}, temp={temperature:.4f}]")
    legitScores = {}
    print("=== LEGITIMATE TRANSACTIONAL & OOD PROBES (16) ===")
    for name, text in legitSamples:
        prob = scoreEmail(text)
        legitScores[name] = prob
        status = "OK" if prob < phishThreshold else "FP!"
        print(f"  {prob*100:5.1f}% [{status}] {name}")

    phishScores = {}
    print("=== REALISTIC PHISHING PROBES (8) ===")
    for name, text in phishSamples:
        prob = scoreEmail(text)
        phishScores[name] = prob
        status = "OK" if prob >= phishThreshold else "FN!"
        print(f"  {prob*100:5.1f}% [{status}] {name}")

    legitPassed = sum(1 for p in legitScores.values() if p < phishThreshold)
    phishPassed = sum(1 for p in phishScores.values() if p >= phishThreshold)
    print(f"Summary: legit below threshold = {legitPassed}/16, phish flagged = {phishPassed}/8")

    for requiredSafe in [
        "Steam Purchase Receipt",
        "Steam Guard Code",
        "Fifth Third Bank Alert",
        "Apple Receipt",
        "Tebex Payment Receipt",
        "YouTube Music Promo",
    ]:
        assert legitScores[requiredSafe] < phishThreshold, f"{requiredSafe} falsely flagged: {legitScores[requiredSafe]:.3f}"

    assert legitPassed >= 15, f"Too many legit false positives: {legitScores}"
    assert phishPassed == 8, f"Missed realistic phishing probes: {phishScores}"
