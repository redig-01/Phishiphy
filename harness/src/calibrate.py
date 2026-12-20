# Fits validation temperature scaling directly on quantized INT8 ONNX logits and picks 3-tier thresholds

import json
import os
import numpy as np
import onnxruntime as ort
from scipy.optimize import minimize_scalar
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification

MAX_LENGTH = 256
ONNX_PATH = "../extension/model-chrome/onnx/model_quantized.onnx"
ONNX_TOKENIZER_DIR = "../extension/model-chrome"


def softmaxLogits(logits, temperature=1.0):
    scaled = logits / float(temperature)
    shifted = scaled - np.max(scaled, axis=1, keepdims=True)
    expVals = np.exp(shifted)
    return expVals / np.sum(expVals, axis=1, keepdims=True)


def computeNll(logits, labels, temperature=1.0):
    probs = softmaxLogits(logits, temperature=temperature)
    chosen = np.clip(probs[np.arange(len(labels)), labels], 1e-7, 1.0)
    return float(-np.mean(np.log(chosen)))


def computeBrier(probsPos, labels):
    return float(np.mean((probsPos - labels) ** 2))


def fitTemperature(logits, labels):
    logitsArr = np.asarray(logits, dtype=np.float64)
    labelsArr = np.asarray(labels, dtype=np.int64)

    result = minimize_scalar(
        lambda temp: computeNll(logitsArr, labelsArr, temperature=temp),
        bounds=(0.2, 10.0),
        method="bounded",
    )
    return round(float(result.x), 4)


def pickThresholds(probs, labels, targetFpr=0.015):
    probsArr = np.asarray(probs, dtype=np.float64)
    labelsArr = np.asarray(labels, dtype=np.int64)

    candidates = np.round(np.arange(0.20, 0.91, 0.01), 2)
    bestPhish = None

    # choose the highest-recall phishing threshold with validation FPR <= 1.5% (clamped to [0.50, 0.85])
    phishCandidates = [t for t in candidates if 0.50 <= t <= 0.85]
    passingPhish = []
    for threshold in phishCandidates:
        preds = (probsArr >= threshold).astype(np.int64)
        tn = int(np.sum((preds == 0) & (labelsArr == 0)))
        fp = int(np.sum((preds == 1) & (labelsArr == 0)))
        fn = int(np.sum((preds == 0) & (labelsArr == 1)))
        tp = int(np.sum((preds == 1) & (labelsArr == 1)))
        fpr = fp / max(fp + tn, 1)
        recall = tp / max(tp + fn, 1)
        f1 = (2 * tp) / max(2 * tp + fp + fn, 1)
        if fpr <= targetFpr:
            passingPhish.append((recall, f1, -abs(threshold - 0.65), threshold))

    if passingPhish:
        passingPhish.sort(reverse=True)
        bestPhish = float(passingPhish[0][3])
    else:
        # fallback to best F1 if no candidate reaches <= targetFpr on validation
        scored = []
        for threshold in phishCandidates:
            preds = (probsArr >= threshold).astype(np.int64)
            tp = int(np.sum((preds == 1) & (labelsArr == 1)))
            fp = int(np.sum((preds == 1) & (labelsArr == 0)))
            fn = int(np.sum((preds == 0) & (labelsArr == 1)))
            f1 = (2 * tp) / max(2 * tp + fp + fn, 1)
            scored.append((f1, threshold))
        scored.sort(reverse=True)
        bestPhish = float(scored[0][1])

    # choose a lower suspicious warning threshold targeting validation FNR <= 0.05
    maxSuspicious = max(0.20, round(bestPhish - 0.15, 2))
    suspCandidates = [t for t in candidates if 0.20 <= t <= maxSuspicious]
    passingSusp = []
    for threshold in suspCandidates:
        preds = (probsArr >= threshold).astype(np.int64)
        tn = int(np.sum((preds == 0) & (labelsArr == 0)))
        fp = int(np.sum((preds == 1) & (labelsArr == 0)))
        fn = int(np.sum((preds == 0) & (labelsArr == 1)))
        tp = int(np.sum((preds == 1) & (labelsArr == 1)))
        fnr = fn / max(tp + fn, 1)
        fpr = fp / max(fp + tn, 1)
        if fnr <= 0.05:
            passingSusp.append((1.0 - fpr, threshold))

    if passingSusp:
        passingSusp.sort(reverse=True)
        bestSuspicious = float(passingSusp[0][1])
    else:
        bestSuspicious = float(min(0.35, maxSuspicious))

    return bestSuspicious, bestPhish


def collectValLogits(modelDir="trained-model", valPath="training-data/val.json", onnxPath=ONNX_PATH, batchSize=32):
    with open(valPath, "r", encoding="utf-8") as valFile:
        valEmails = json.load(valFile)

    texts = [email["text"] for email in valEmails]
    labels = np.array([email["label"] for email in valEmails], dtype=np.int64)
    allLogits = []

    if onnxPath and os.path.exists(onnxPath):
        print(f"Calibrating on quantized INT8 ONNX logits: {onnxPath}")
        tokenizer = AutoTokenizer.from_pretrained(ONNX_TOKENIZER_DIR if os.path.exists(ONNX_TOKENIZER_DIR) else modelDir)
        session = ort.InferenceSession(onnxPath, providers=["CPUExecutionProvider"])
        sessionInputNames = {inp.name for inp in session.get_inputs()}
        for text in texts:
            encoded = tokenizer(text, truncation=True, max_length=MAX_LENGTH, return_tensors="np")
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
            allLogits.append(session.run(["logits"], ortInputs)[0][0])
        return np.vstack(allLogits), labels

    print("ONNX model not found; falling back to PyTorch logits")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(modelDir)
    model = AutoModelForSequenceClassification.from_pretrained(modelDir).to(device)
    model.eval()

    with torch.no_grad():
        for start in range(0, len(texts), batchSize):
            batchTexts = texts[start : start + batchSize]
            encoded = tokenizer(
                batchTexts,
                truncation=True,
                padding=True,
                max_length=MAX_LENGTH,
                return_tensors="pt",
            ).to(device)
            outputs = model(**encoded)
            allLogits.append(outputs.logits.cpu().numpy())

    return np.vstack(allLogits), labels


def calibrateModel():
    logits, labels = collectValLogits()
    rawProbs = softmaxLogits(logits, temperature=1.0)[:, 1]
    rawNll = computeNll(logits, labels, temperature=1.0)
    rawBrier = computeBrier(rawProbs, labels)

    temperature = fitTemperature(logits, labels)
    calProbs = softmaxLogits(logits, temperature=temperature)[:, 1]
    calNll = computeNll(logits, labels, temperature=temperature)
    calBrier = computeBrier(calProbs, labels)

    suspiciousThreshold, phishingThreshold = pickThresholds(calProbs, labels, targetFpr=0.015)

    calibrationData = {
        "temperature": temperature,
        "suspiciousThreshold": suspiciousThreshold,
        "phishingThreshold": phishingThreshold,
        "maxLength": MAX_LENGTH,
    }

    with open("calibration.json", "w", encoding="utf-8") as outFile:
        json.dump(calibrationData, outFile, indent=2)

    extDataDir = "../extension/data"
    os.makedirs(extDataDir, exist_ok=True)
    with open(f"{extDataDir}/calibration.json", "w", encoding="utf-8") as outFile:
        json.dump(calibrationData, outFile, indent=2)

    print(f"validation NLL:   raw={rawNll:.4f} -> calibrated={calNll:.4f}")
    print(f"validation Brier: raw={rawBrier:.4f} -> calibrated={calBrier:.4f}")
    print(f"calibration saved: {calibrationData}")


if __name__ == "__main__":
    calibrateModel()
