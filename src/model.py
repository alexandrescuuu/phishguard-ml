from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split
from src.dataset import build_training_dataset
from src.features import extract_url_features, vectorize_url

MODEL_PATH = Path("artifacts/phishing_rf.joblib")


class PhishingDetector:
    def __init__(self):
        self.clf = RandomForestClassifier(
            n_estimators=150,
            max_depth=10,
            random_state=42,
            class_weight="balanced",
        )

    def train(self) -> dict:
        urls, labels = build_training_dataset(samples_per_class=500)
        X = np.array([vectorize_url(u) for u in urls])
        y = np.array(labels)

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        self.clf.fit(X_train, y_train)

        preds = self.clf.predict(X_test)
        probs = self.clf.predict_proba(X_test)[:, 1]
        report = classification_report(y_test, preds, output_dict=True)
        auc = roc_auc_score(y_test, probs)

        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.clf, MODEL_PATH)

        return {
            "accuracy": round(report["accuracy"], 4),
            "roc_auc": round(float(auc), 4),
            "phishing_f1": round(report["1"]["f1-score"], 4),
        }

    def load_or_train(self) -> None:
        if MODEL_PATH.exists():
            self.clf = joblib.load(MODEL_PATH)
        else:
            self.train()

    def inspect_url(self, url: str) -> dict:
        feats = extract_url_features(url)
        vec = np.array([vectorize_url(url)])
        prob_phishing = float(self.clf.predict_proba(vec)[0][1])

        reasons = []
        if feats["has_ip_address"] == 1.0:
            reasons.append("Uses raw IPv4 address instead of a domain name")
        if feats["is_https"] == 0.0:
            reasons.append("Unencrypted HTTP connection")
        if feats["suspicious_tld"] == 1.0:
            reasons.append("Uses high-risk top-level domain (TLD)")
        if feats["min_brand_edit_distance"] <= 2:
            reasons.append("Potential brand typosquatting detected (Levenshtein distance <= 2)")
        if feats["sensitive_keyword_count"] >= 2:
            reasons.append("Multiple credential-harvesting keywords in URL")
        if feats["subdomain_depth"] >= 2:
            reasons.append("Abnormally deep subdomain nesting")

        verdict = "PHISHING" if prob_phishing >= 0.5 else "LEGITIMATE"
        return {
            "url": url,
            "verdict": verdict,
            "risk_score": round(prob_phishing * 100, 2),
            "reasons": reasons,
            "features": feats,
        }
