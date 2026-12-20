# pulling our initial human data and saving to our json files

from datasets import load_dataset # huggingface import to download data

enron = load_dataset("Setfit/enron_spam", split="train")
enron.to_json("raw/enron_raw.json")
nazario = load_dataset("AreLit/PhishNChips", "emails", split="real_phishing_validation")
nazario.to_json("raw/nazario_raw.json")
