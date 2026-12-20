# Trains the TF-IDF + Logistic Regression baseline classifier for comparison against DistilBERT

import json
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline


def trainBaseline(trainPath="training-data/train.json", outputPath="baseline.joblib"):
    with open(trainPath, "r", encoding="utf-8") as trainFile:
        trainEmails = json.load(trainFile)

    trainTexts = [email["text"] for email in trainEmails]
    trainLabels = [email["label"] for email in trainEmails]

    baselineModel = make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), max_features=20000),
        LogisticRegression(max_iter=1000, random_state=42),
    )
    baselineModel.fit(trainTexts, trainLabels)
    joblib.dump(baselineModel, outputPath)
    return baselineModel


if __name__ == "__main__":
    trainBaseline()
    print("baseline saved")
