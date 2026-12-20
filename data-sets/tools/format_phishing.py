# Formatting and deduping raw content from our phishing data and putting into our phishing_human.json

import json

phishing = []
seen = set()

for line in open("raw/nazario_raw.json"):
    row = json.loads(line)
    email = row["email_content"] # not content, must be email_content
    email = json.loads(email) # bug fix

    if row["phish_label"] == 1 and email["body"] not in seen:
        seen.add(email["body"])
        phishing.append({
            "subject": email.get("subject"), #cannot be a row
            "body": email["body"], #null issue, changed from .get
            "label": "phishing",
            "source": "Nazario",
            "date": email.get("date"), #cannot be a row
        })
json.dump (phishing, open("phishing_human.json", "w"), indent = 1)