# Cleans email text and removes duplicate/empty rows so training and inference stay consistent

import json
import re


def cleaner(text):
    text = (text or "").lower()  # easiest to just turn lowercase
    text = re.sub(r"<[^>]+>", " ", text)  # remove html tags
    text = re.sub(r"&\w+;", " ", text)  # remove html entities
    text = re.sub(r"\{[^}]*\}", " ", text)  # remove css blocks
    text = re.sub(r"\S+@\S+", " ", text)  # remove email addresses
    text = text.replace("monkey.org", " ")  # remove nazario corpus domain
    text = re.sub(r"[^a-z0-9]", " ", text)  # keep only lowercase letters and digits
    return " ".join(text.split())  # collapse extra spaces


def clean_file(name):
    with open(name, "r", encoding="utf-8") as inputFile:
        emails = json.load(inputFile)

    kept = []
    seen = set()

    for email in emails:
        email["subject"] = cleaner(email.get("subject"))
        email["body"] = cleaner(email.get("body"))

        if email["body"] and email["body"] not in seen:
            seen.add(email["body"])
            kept.append(email)

    with open(name, "w", encoding="utf-8") as outputFile:
        json.dump(kept, outputFile, indent=1)

    print(f"cleaned {name}: {len(kept)} kept (from {len(emails)})")


if __name__ == "__main__":
    clean_file("legitimate_human.json")
    clean_file("phishing_human.json")
    clean_file("legitimate_ai.json")
    clean_file("phishing_ai.json")
