# Splits the 4 datasets into stratified 70/15/15 train/val/test sets while keeping near-duplicates together

import json
import random
from collections import Counter
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

DATA_FILES = [
    "legitimate_human.json",
    "phishing_human.json",
    "legitimate_ai.json",
    "phishing_ai.json",
    "legitimate_transactional.json",
    "phishing_transactional.json",
]


def loadDatasetEmails(dataDir="training-data"):
    datasetEmails = []
    for dataType in DATA_FILES:
        with open(f"{dataDir}/{dataType}", "r", encoding="utf-8") as dataFile:
            for rawEmail in json.load(dataFile):
                subject = rawEmail.get("subject") or ""
                body = rawEmail.get("body") or ""
                text = (subject + " " + body).strip()
                label = 1 if "phishing" in dataType else 0  # 1 = phishing, 0 = legit
                if "transactional" in dataType:
                    group = "transactional"
                elif "ai" in dataType:
                    group = "ai"
                else:
                    group = "human"
                datasetEmails.append({"text": text, "label": label, "group": group})
    return datasetEmails


def clusterSimilarEmails(datasetEmails, threshold=0.85):
    count = len(datasetEmails)
    if count == 0:
        return []
    if count == 1:
        return [[0]]

    texts = [email["text"] for email in datasetEmails]
    vectorizer = TfidfVectorizer(max_features=10000, ngram_range=(1, 2))
    tfidfMatrix = vectorizer.fit_transform(texts)
    simMatrix = cosine_similarity(tfidfMatrix)

    parent = list(range(count))

    def findRoot(idx):
        while parent[idx] != idx:
            parent[idx] = parent[parent[idx]]
            idx = parent[idx]
        return idx

    def unionNodes(idxA, idxB):
        rootA = findRoot(idxA)
        rootB = findRoot(idxB)
        if rootA != rootB:
            parent[rootA] = rootB

    rows, cols = np.where(np.triu(simMatrix, k=1) >= threshold)
    for rowIdx, colIdx in zip(rows, cols):
        unionNodes(int(rowIdx), int(colIdx))

    clusterMap = {}
    for idx in range(count):
        clusterMap.setdefault(findRoot(idx), []).append(idx)

    return list(clusterMap.values())


def pickMajorityStratum(clusterIndices, datasetEmails):
    strata = [f"{datasetEmails[idx]['group']}_{datasetEmails[idx]['label']}" for idx in clusterIndices]
    return Counter(strata).most_common(1)[0][0]


def stratifiedGroupSplit(datasetEmails, seed=42, simThreshold=0.85, trainRatio=0.70, valRatio=0.15):
    rng = random.Random(seed)
    clusters = clusterSimilarEmails(datasetEmails, threshold=simThreshold)

    # group clusters by majority stratum so a near-duplicate cluster is never split across sets
    clustersByStratum = {}
    for clusterIndices in clusters:
        stratum = pickMajorityStratum(clusterIndices, datasetEmails)
        clustersByStratum.setdefault(stratum, []).append(clusterIndices)

    trainEmails = []
    valEmails = []
    testEmails = []

    for stratum in sorted(clustersByStratum.keys()):
        stratumClusters = clustersByStratum[stratum]
        rng.shuffle(stratumClusters)

        stratumTotal = sum(len(c) for c in stratumClusters)
        trainTarget = stratumTotal * trainRatio
        valTarget = stratumTotal * valRatio

        stratumTrainCount = 0
        stratumValCount = 0

        for clusterIndices in stratumClusters:
            clusterRows = [datasetEmails[idx] for idx in clusterIndices]
            if stratumTrainCount < trainTarget:
                trainEmails.extend(clusterRows)
                stratumTrainCount += len(clusterRows)
            elif stratumValCount < valTarget:
                valEmails.extend(clusterRows)
                stratumValCount += len(clusterRows)
            else:
                testEmails.extend(clusterRows)

    rng.shuffle(trainEmails)
    rng.shuffle(valEmails)
    rng.shuffle(testEmails)

    clusterStats = {
        "totalClusters": len(clusters),
        "largestCluster": max((len(c) for c in clusters), default=0),
        "multiClusters": sum(1 for c in clusters if len(c) > 1),
    }
    return trainEmails, valEmails, testEmails, clusterStats


def countLeaks(trainEmails, evalEmails, simThreshold=0.85, vectorizer=None):
    if not trainEmails or not evalEmails:
        return {"prefixLeaks": 0, "cosineLeaks": 0}

    # check exact first-10-word overlap
    trainPrefixes = {" ".join(email["text"].split()[:10]) for email in trainEmails}
    prefixLeaks = sum(" ".join(email["text"].split()[:10]) in trainPrefixes for email in evalEmails)

    # use the shared vectorizer when provided so rare eval tokens are not silently dropped
    trainTexts = [email["text"] for email in trainEmails]
    evalTexts = [email["text"] for email in evalEmails]
    if vectorizer is None:
        vectorizer = TfidfVectorizer(max_features=10000, ngram_range=(1, 2))
        vectorizer.fit(trainTexts + evalTexts)
    trainMatrix = vectorizer.transform(trainTexts)
    evalMatrix = vectorizer.transform(evalTexts)
    maxSims = cosine_similarity(evalMatrix, trainMatrix).max(axis=1)
    cosineLeaks = int(np.sum(maxSims >= simThreshold))

    return {"prefixLeaks": prefixLeaks, "cosineLeaks": cosineLeaks}


def countByStratum(emails):
    return dict(sorted(Counter(f"{email['group']}_{email['label']}" for email in emails).items()))


if __name__ == "__main__":
    datasetEmails = loadDatasetEmails("training-data")
    trainEmails, valEmails, testEmails, clusterStats = stratifiedGroupSplit(
        datasetEmails, seed=42, simThreshold=0.85
    )

    with open("training-data/train.json", "w", encoding="utf-8") as trainFile:
        json.dump(trainEmails, trainFile, indent=1)
    with open("training-data/val.json", "w", encoding="utf-8") as valFile:
        json.dump(valEmails, valFile, indent=1)
    with open("training-data/test.json", "w", encoding="utf-8") as testFile:
        json.dump(testEmails, testFile, indent=1)

    sharedVectorizer = TfidfVectorizer(max_features=10000, ngram_range=(1, 2))
    sharedVectorizer.fit([email["text"] for email in datasetEmails])
    valLeaks = countLeaks(trainEmails, valEmails, simThreshold=0.85, vectorizer=sharedVectorizer)
    testLeaks = countLeaks(trainEmails, testEmails, simThreshold=0.85, vectorizer=sharedVectorizer)

    print(
        f"total: {len(datasetEmails)} | train: {len(trainEmails)} | "
        f"val: {len(valEmails)} | test: {len(testEmails)}"
    )
    print(f"clusters: {clusterStats}")
    print(f"train strata: {countByStratum(trainEmails)}")
    print(f"val strata:   {countByStratum(valEmails)}")
    print(f"test strata:  {countByStratum(testEmails)}")
    print(f"val leaks:  {valLeaks}")
    print(f"test leaks: {testLeaks}")

    assert valLeaks["cosineLeaks"] == 0, f"Validation set has near-duplicate leaks: {valLeaks}"
    assert testLeaks["cosineLeaks"] == 0, f"Test set has near-duplicate leaks: {testLeaks}"
    print("split complete with zero cosine near-duplicate leakage")
