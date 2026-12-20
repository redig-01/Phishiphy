# Evaluates Baseline, PyTorch Transformer, Quantized INT8 ONNX, and Full Hybrid Pipeline on test.json

import ipaddress
import json
import math
import re
import time
from urllib.parse import urlparse
import joblib
import numpy as np
import onnxruntime as ort
import torch
from sklearn.metrics import classification_report, confusion_matrix
from transformers import AutoTokenizer, AutoModelForSequenceClassification

URL_REGEX = re.compile(r"(?:https?:\/\/[^\s<>\"']+|www\.[^\s<>\"']+)", re.I)


def softmaxPos(logits, temperature=1.0):
    scaled = logits / float(temperature)
    shifted = scaled - np.max(scaled, axis=1, keepdims=True)
    expVals = np.exp(shifted)
    probs = expVals / np.sum(expVals, axis=1, keepdims=True)
    return probs[:, 1]


def extractUrls(rawText):
    urls = []
    for match in URL_REGEX.findall(rawText or ""):
        cleaned = match.rstrip(".,;:!?)\"]'")
        if not re.match(r"^https?://", cleaned, re.I):
            cleaned = "http://" + cleaned
        urls.append(cleaned)
    return urls


def isIpHost(hostname):
    cleanHost = (hostname or "").strip("[]")
    try:
        ipaddress.ip_address(cleanHost)
        return True
    except ValueError:
        return False


def getRootDomain(hostname):
    parts = [p for p in (hostname or "").lower().rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in {"co", "org", "gov", "ac", "net"} and len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def evalRulesLite(rawEmail, rules):
    # mirrors extension/src/rules.js Layer 1 scoring for offline Python hybrid evaluation
    lowerEmail = (rawEmail or "").lower()
    hardBlock = False
    ruleScore = 0
    urls = extractUrls(rawEmail)

    blacklist = [d.lower() for d in rules.get("blacklist", [])]
    shorteners = {d.lower() for d in rules.get("shorteners", [])}
    suspiciousHosts = [s.lower() for s in rules.get("suspiciousHosts", [])]
    protectedBrands = rules.get("protectedBrands", {})
    dangerousExts = [e.lower() for e in rules.get("dangerousExtensions", [])]

    shortenerHit = False
    suspHostHit = False

    for rawUrl in urls:
        try:
            parsed = urlparse(rawUrl)
            host = (parsed.hostname or "").lower()
        except ValueError:
            continue
        if not host:
            continue

        if any(host == bad or host.endswith("." + bad) for bad in blacklist):
            hardBlock = True
            ruleScore += 100
        if isIpHost(host):
            hardBlock = True
            ruleScore += 95
        if parsed.username:
            hardBlock = True
            ruleScore += 95
        if "xn--" in host or any(ord(ch) > 127 for ch in host):
            ruleScore += 35

        root = getRootDomain(host)
        if not shortenerHit and root in shorteners:
            ruleScore += 15
            shortenerHit = True
        if not suspHostHit and any(host.endswith(suffix) for suffix in suspiciousHosts):
            ruleScore += 15
            suspHostHit = True

        normalizedHost = host.translate(str.maketrans("0135", "oles"))
        for brand, officialDomains in protectedBrands.items():
            if brand in normalizedHost and root not in officialDomains:
                ruleScore += 35
                break

    for ext in dangerousExts:
        if re.search(r"\b[\w-]+" + re.escape(ext) + r"\b", lowerEmail):
            ruleScore += 25
            break

    # word-boundary keyword matching with overlap suppression so phrases do not double-count
    normalizedText = re.sub(r"\s+", " ", lowerEmail)
    matchedSpans = []
    keywordScore = 0
    keywordsConfig = rules.get("keywords", {})
    if isinstance(keywordsConfig, dict):
        for categoryItems in keywordsConfig.values():
            categoryHit = False
            for phrase in sorted(categoryItems, key=len, reverse=True):
                for match in re.finditer(r"\b" + re.escape(phrase.lower()) + r"\b", normalizedText):
                    start, end = match.span()
                    if any(not (end <= s or start >= e) for s, e in matchedSpans):
                        continue
                    matchedSpans.append((start, end))
                    if not categoryHit:
                        keywordScore += 10
                        categoryHit = True
    ruleScore += min(30, keywordScore)
    return hardBlock, ruleScore


def combineScoreValue(hardBlock, ruleScore, mlProb, phishingThreshold):
    if hardBlock:
        return 1
    mlScore = mlProb * 100.0
    softBoost = min(35.0, float(ruleScore))
    risk = min(100.0, mlScore + softBoost * (1.0 - mlScore / 100.0))
    return 1 if risk >= (phishingThreshold * 100.0) else 0


def predictTorchLogits(texts, modelDir="trained-model", maxLength=256, batchSize=32):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"PyTorch evaluation device: {device}")
    tokenizer = AutoTokenizer.from_pretrained(modelDir)
    model = AutoModelForSequenceClassification.from_pretrained(modelDir).to(device)
    model.eval()

    allLogits = []
    with torch.no_grad():
        for start in range(0, len(texts), batchSize):
            batchTexts = texts[start : start + batchSize]
            encoded = tokenizer(
                batchTexts,
                truncation=True,
                padding=True,
                max_length=maxLength,
                return_tensors="pt",
            ).to(device)
            outputs = model(**encoded)
            allLogits.append(outputs.logits.cpu().numpy())
    return np.vstack(allLogits)


def predictOnnxLogitsAndLatency(texts, onnxPath="../extension/model-chrome/onnx/model_quantized.onnx", modelDir="trained-model", maxLength=256):
    tokenizer = AutoTokenizer.from_pretrained(modelDir)
    session = ort.InferenceSession(onnxPath, providers=["CPUExecutionProvider"])
    sessionInputNames = {inp.name for inp in session.get_inputs()}

    allLogits = []
    latenciesMs = []

    for text in texts:
        startTime = time.perf_counter()
        encoded = tokenizer(text, truncation=True, max_length=maxLength, return_tensors="np")
        ortInputs = {
            "input_ids": encoded["input_ids"].astype(np.int64),
            "attention_mask": encoded["attention_mask"].astype(np.int64),
        }
        if "token_type_ids" in sessionInputNames:
            tokenTypes = encoded.get("token_type_ids")
            ortInputs["token_type_ids"] = (
                tokenTypes.astype(np.int64) if tokenTypes is not None
                else np.zeros_like(ortInputs["input_ids"], dtype=np.int64)
            )
        logits = session.run(["logits"], ortInputs)[0]
        latenciesMs.append((time.perf_counter() - startTime) * 1000.0)
        allLogits.append(logits[0])

    return np.vstack(allLogits), np.array(latenciesMs)


def printMetrics(title, labels, preds):
    print(f"-- {title} --")
    print(classification_report(labels, preds, target_names=["Legit", "Phishing"], digits=3))
    tn, fp, fn, tp = confusion_matrix(labels, preds, labels=[0, 1]).ravel()
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)
    print(f"Confusion Matrix: TN={tn} FP={fp} FN={fn} TP={tp}")
    print(f"Accuracy={acc:.4f} | FPR={fpr:.4f} | FNR={fnr:.4f}\n")
    return {"acc": acc, "fpr": fpr, "fnr": fnr, "recall": tp / max(tp + fn, 1)}


def runEvaluation():
    with open("training-data/test.json", "r", encoding="utf-8") as testFile:
        testEmails = json.load(testFile)
    with open("calibration.json", "r", encoding="utf-8") as calFile:
        calibration = json.load(calFile)
    with open("../extension/data/rules.json", "r", encoding="utf-8") as rulesFile:
        rules = json.load(rulesFile)

    temperature = calibration["temperature"]
    phishThreshold = calibration["phishingThreshold"]
    maxLength = calibration.get("maxLength", 256)

    baselineModel = joblib.load("baseline.joblib")
    allTexts = [email["text"] for email in testEmails]
    allLabels = np.array([email["label"] for email in testEmails], dtype=np.int64)
    allGroups = np.array([email["group"] for email in testEmails])

    baselinePreds = np.array(baselineModel.predict(allTexts), dtype=np.int64)
    torchLogits = predictTorchLogits(allTexts, maxLength=maxLength)
    torchProbs = softmaxPos(torchLogits, temperature=temperature)
    torchPreds = (torchProbs >= phishThreshold).astype(np.int64)

    onnxLogits, latenciesMs = predictOnnxLogitsAndLatency(allTexts, maxLength=maxLength)
    onnxProbs = softmaxPos(onnxLogits, temperature=temperature)
    onnxPreds = (onnxProbs >= phishThreshold).astype(np.int64)

    hybridPreds = []
    for text, prob in zip(allTexts, onnxProbs):
        hardBlock, ruleScore = evalRulesLite(text, rules)
        hybridPreds.append(combineScoreValue(hardBlock, ruleScore, prob, phishThreshold))
    hybridPreds = np.array(hybridPreds, dtype=np.int64)

    p50 = float(np.percentile(latenciesMs, 50))
    p95 = float(np.percentile(latenciesMs, 95))
    modelLabel = "PyTorch Transformer"
    try:
        with open("trained-model/config.json", "r", encoding="utf-8") as cfgFile:
            cfg = json.load(cfgFile)
        backbone = cfg.get("_name_or_path") or cfg.get("model_type") or ""
        if backbone:
            print(f"Transformer backbone: {backbone}")
    except OSError:
        pass
    print(f"Calibration: temperature={temperature}, suspicious={calibration['suspiciousThreshold']}, phishing={phishThreshold}")
    print(f"Quantized ONNX CPU latency (single-email, tokenize+infer): p50={p50:.1f} ms | p95={p95:.1f} ms\n")

    summary = {}
    for splitName, mask in [
        ("human", allGroups == "human"),
        ("ai", allGroups == "ai"),
        ("transactional", allGroups == "transactional"),
        ("overall", np.ones(len(testEmails), dtype=bool)),
    ]:
        print(f"================ {splitName.upper()} (n={int(np.sum(mask))}) ================")
        splitLabels = allLabels[mask]
        printMetrics(f"Baseline ({splitName})", splitLabels, baselinePreds[mask])
        printMetrics(f"{modelLabel} ({splitName})", splitLabels, torchPreds[mask])
        summary[f"onnx_{splitName}"] = printMetrics(f"Quantized ONNX INT8 ({splitName})", splitLabels, onnxPreds[mask])
        summary[f"hybrid_{splitName}"] = printMetrics(f"Hybrid Rules+ONNX ({splitName})", splitLabels, hybridPreds[mask])

    # print project target scorecard using the deployed hybrid pipeline
    ov = summary["hybrid_overall"]
    ai = summary["hybrid_ai"]
    tx = summary["hybrid_transactional"]
    print("================ OBJECTIVE SCORECARD (HYBRID DEPLOYED) ================")
    print(f"Overall Accuracy >= 95%: {ov['acc']*100:.2f}% ({'PASS' if ov['acc'] >= 0.95 else 'MISS'})")
    print(f"Overall FPR < 2%:        {ov['fpr']*100:.2f}% ({'PASS' if ov['fpr'] < 0.02 else 'MISS'})")
    print(f"Overall FNR < 5%:        {ov['fnr']*100:.2f}% ({'PASS' if ov['fnr'] < 0.05 else 'MISS'})")
    print(f"AI Phishing Recall>=90%: {ai['recall']*100:.2f}% ({'PASS' if ai['recall'] >= 0.90 else 'MISS'})")
    print(f"AI Legit FPR < 3%:       {ai['fpr']*100:.2f}% ({'PASS' if ai['fpr'] < 0.03 else 'MISS'})")
    print(f"Transact. Recall >= 90%: {tx['recall']*100:.2f}% ({'PASS' if tx['recall'] >= 0.90 else 'MISS'})")
    print(f"Transact. FPR < 3%:      {tx['fpr']*100:.2f}% ({'PASS' if tx['fpr'] < 0.03 else 'MISS'})")
    print(f"CPU ONNX p95 < 500 ms:   {p95:.1f} ms ({'PASS' if p95 < 500 else 'MISS'})")


if __name__ == "__main__":
    runEvaluation()
