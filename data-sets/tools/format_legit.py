# Formatting and deduping raw content from our legit data and putting into our legitimate_human.json

import json

legit = []
seen = set()

for line in open("raw/enron_raw.json"):
    row = json.loads(line)

    if row["label"] == 0 and row["message"] not in seen: # subject, body, label, source, date (note required)
        seen.add(row["message"])
        legit.append({
            "subject": row["subject"],
            "body": row["message"],
            "label": "legit",
            "source": "Enron",
            "date": row["date"],
        })
json.dump (legit, open("legitimate_human.json", "w"), indent = 1)
