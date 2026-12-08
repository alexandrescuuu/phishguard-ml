import random

LEGIT_DOMAINS = [
    "https://github.com",
    "https://python.org",
    "https://google.com",
    "https://stackoverflow.com",
    "https://wikipedia.org",
    "https://microsoft.com",
    "https://apple.com",
    "https://amazon.com",
    "https://revolut.com",
    "https://ing.ro",
    "https://bcr.ro",
    "https://netflix.com",
    "https://scikit-learn.org",
    "https://pypi.org",
    "https://ycombinator.com",
]

PHISHING_TEMPLATES = [
    "http://paypa1-secure-login.xyz{rand}",
    "http://micros0ft-update-auth.top{rand}",
    "http://192.168.{a}.{b}/banking/bt24/login.php",
    "https://security-check.tk",
    "http://amaz0n-billing-alert.icu{rand}",
    "https://support-center.ml",
    "http://ing-ro-secure-banking.gq{rand}",
    "http://g00gle-drive-shared-doc.buzz",
    "https://binance-wallet-unlock.work{rand}",
    "http://netfl1x-payment-declined.cf",
]


def build_training_dataset(samples_per_class: int = 400, seed: int = 42) -> tuple[list[str], list[int]]:
    rng = random.Random(seed)
    urls: list[str] = []
    labels: list[int] = []

    for _ in range(samples_per_class):
        base = rng.choice(LEGIT_DOMAINS)
        suffix = f"&ref={rng.randint(100, 9999)}" if "?" in base else f"?page={rng.randint(1, 50)}"
        urls.append(base + (suffix if rng.random() > 0.4 else ""))
        labels.append(0)

    for _ in range(samples_per_class):
        tpl = rng.choice(PHISHING_TEMPLATES)
        phish = tpl.format(
            rand=rng.randint(100000, 999999),
            a=rng.randint(1, 254),
            b=rng.randint(1, 254),
        )
        urls.append(phish)
        labels.append(1)

    return urls, labels
