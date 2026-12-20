# Scanner data

- [rules.json](rules.json) contains domain lists, brand aliases, and phrases used by the rule engine. The original list drew on [PhishTank](https://phishtank.org/) and [FTC phishing guidance](https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams).
- [threat-bloom.json](threat-bloom.json) is the compiled domain snapshot. The [builder](../../harness/src/build-threat-bloom.py) can incorporate local feed data. The browser does not refresh the snapshot over the network.
- [calibration.json](calibration.json) contains the model temperature, thresholds, and input length from [validation](../../harness/src/calibrate.py).
