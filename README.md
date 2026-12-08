#  PhishGuard ML

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![ML](https://img.shields.io/badge/Machine_Learning-Random_Forest-FF8C00?style=for-the-badge&logo=scikitlearn&logoColor=white)
![Security](https://img.shields.io/badge/Cybersecurity-Phishing_Detection-DC3545?style=for-the-badge&logo=shield&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-Pytest-2E8B57?style=for-the-badge&logo=pytest&logoColor=white)

A machine learning phishing URL detection engine combining lexical feature engineering, Shannon entropy analysis, Levenshtein typosquatting detection, and Random Forest classification with explainable risk indicators.

---

##  Key Features

- **15-Dimension Lexical & Structural Extractor:** Analyzes URL/hostname length, digit ratios, subdomain nesting depth, HTTP vs. HTTPS transport, high-risk TLDs, and raw IPv4 hostnames.
- **Brand Typosquatting Detection:** Computes Levenshtein edit distance against protected financial and tech brands (e.g., `paypa1` -> `paypal`, edit distance = 1).
- **Shannon Entropy Scoring:** Measures hostname character randomness to flag algorithmically generated domains (DGA).
- **Explainable Verdicts:** Returns calibrated risk probabilities alongside human-readable security indicators.

---

##  Detection Pipeline

    Raw URL ──► Lexical & Structural Parser (15 features)
                     │
                     ├──► Shannon Entropy & Digit Ratio
                     ├──► Levenshtein Typosquatting Distance
                     └──► High-Risk TLD & IPv4 Checks
                     ▼
              Random Forest Classifier ──► Verdict + Calibrated Risk Score + Explanations

---

##  Project Structure

    phishguard-ml/
    ├── src/
    │   ├── __init__.py
    │   ├── features.py       # 15-feature lexical extractor & Levenshtein distance
    │   ├── dataset.py        # Balanced synthetic URL dataset generator
    │   ├── model.py          # Random Forest training, evaluation & explainable inference
    │   └── cli.py            # Interactive Rich URL scanner
    ├── tests/
    │   └── test_detector.py  # Pytest unit tests for feature extraction & classification
    ├── requirements.txt
    └── README.md

---

