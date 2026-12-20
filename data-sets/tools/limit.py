# capping each to 1000 emails, picked randomly

import json
import random

random.seed(42) # random pick

def limit(name):
    emails = json.load(open(name))
    if len(emails) > 856: # if theres more than 1000 were going to remove #changed
        emails = random.sample(emails, 856) # randomly picking # changed

    json.dump(emails, open(name, "w"), indent = 1)

limit("legitimate_human.json")
limit("phishing_human.json")
limit("phishing_ai.json")
limit("legitimate_ai.json")