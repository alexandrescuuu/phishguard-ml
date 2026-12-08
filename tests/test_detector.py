from src.features import extract_url_features, levenshtein_distance
from src.model import PhishingDetector


def test_typosquatting_and_features():
    assert levenshtein_distance("paypa1", "paypal") == 1
    feats = extract_url_features("http://paypa1-login.xyz")
    assert feats["suspicious_tld"] == 1.0
    assert feats["is_https"] == 0.0
    assert feats["min_brand_edit_distance"] == 1.0


def test_model_classification():
    detector = PhishingDetector()
    metrics = detector.train()
    assert metrics["roc_auc"] > 0.95

    phish = detector.inspect_url("http://micros0ft-verify-account.top")
    legit = detector.inspect_url("https://python.org")

    assert phish["verdict"] == "PHISHING"
    assert legit["verdict"] == "LEGITIMATE"

