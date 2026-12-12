"""
Lab 02 — Threats and Vulnerabilities.

* A THREAT is anything that could cause harm (malware, a phisher, a flood of
  traffic). A VULNERABILITY is a weakness a threat can use (no updates, a reused
  password). RISK is the chance that a threat exploits a vulnerability, times
  the damage it would do (Lab 13).

1. ``threats()`` — the threat library from datasets/threats.json: what each
   threat is, a real-world example, how to prevent it and which lab covers it.
2. ``score_checklist()`` — a 15-question yes/no self-assessment. Every "no" is
   a vulnerability; answers are weighted by how much damage the gap allows.

        score = 100 × (weight of "yes" answers) / (total weight)
        Low risk ≥ 80 · Medium risk 50–79 · High risk < 50
"""

import json
from functools import lru_cache

from app.config import DATASETS_DIR

REQUIRED_THREAT_FIELDS = {"id", "name", "category", "description", "example", "prevention", "related_lab"}
LOW_RISK_FROM = 80
MEDIUM_RISK_FROM = 50

#: The checklist. "Yes" is always the secure answer. weight: 3 = critical, 2 = important, 1 = good practice.
CHECKLIST = [
    {"id": "unique_passwords", "lab": 3, "weight": 3,
     "question": "Do you use a different, strong password (12+ characters) for every important account?",
     "advice": "Use a unique 12+ character password or passphrase for every account — a password manager makes this easy."},
    {"id": "mfa", "lab": 3, "weight": 3,
     "question": "Is multi-factor authentication on for your email, bank and university accounts?",
     "advice": "Turn on multi-factor authentication (an app or security key) — it stops most account takeovers."},
    {"id": "password_manager", "lab": 3, "weight": 2,
     "question": "Do you keep your passwords in a password manager?",
     "advice": "Store passwords in a reputable password manager instead of a notebook, browser notes or memory tricks."},
    {"id": "updates", "lab": 2, "weight": 3,
     "question": "Do your operating system and apps install security updates automatically?",
     "advice": "Turn on automatic updates — most attacks use flaws that already have a fix."},
    {"id": "antivirus", "lab": 9, "weight": 2,
     "question": "Is antivirus (e.g. Microsoft Defender) running and up to date?",
     "advice": "Keep Microsoft Defender or another antivirus switched on with current signatures."},
    {"id": "firewall", "lab": 8, "weight": 2,
     "question": "Is your device's firewall switched on?",
     "advice": "Switch the firewall on so unexpected incoming connections are blocked."},
    {"id": "backups", "lab": 13, "weight": 3,
     "question": "Do you back up important files at least weekly, with one copy kept offline or in the cloud?",
     "advice": "Back up weekly using the 3-2-1 rule (3 copies, 2 media, 1 off-site) — the only reliable cure for ransomware."},
    {"id": "disk_encryption", "lab": 4, "weight": 2,
     "question": "Is your laptop / phone storage encrypted (BitLocker, FileVault or phone encryption)?",
     "advice": "Turn on device encryption (BitLocker / FileVault) so a lost or stolen device does not leak your data."},
    {"id": "screen_lock", "lab": 3, "weight": 1,
     "question": "Do your devices lock automatically with a PIN, password or fingerprint?",
     "advice": "Set an automatic screen lock of a few minutes with a PIN or biometric."},
    {"id": "phishing_checks", "lab": 10, "weight": 3,
     "question": "Before clicking a link in an email, do you check the sender and where the link really goes?",
     "advice": "Check the real sender and hover over links before clicking; when in doubt, type the address yourself."},
    {"id": "https_only", "lab": 7, "weight": 2,
     "question": "Do you only enter passwords and card details on HTTPS websites?",
     "advice": "Never enter passwords or card details on a site without HTTPS, and do not ignore certificate warnings."},
    {"id": "public_wifi", "lab": 7, "weight": 2,
     "question": "Do you avoid public Wi-Fi for sensitive tasks, or use a VPN on it?",
     "advice": "Avoid banking or logins on public Wi-Fi, or use a trusted VPN / your mobile data instead."},
    {"id": "official_downloads", "lab": 9, "weight": 2,
     "question": "Do you install software only from official stores and publisher websites?",
     "advice": "Install software only from official sources — cracked software is a common way to get malware."},
    {"id": "standard_account", "lab": 2, "weight": 1,
     "question": "Do you use a standard (non-administrator) account for everyday work?",
     "advice": "Use a standard account day-to-day and an administrator account only when installing software."},
    {"id": "no_code_sharing", "lab": 2, "weight": 3,
     "question": "Do you refuse to share passwords or one-time codes with anyone — even 'IT support'?",
     "advice": "Never share passwords or one-time codes; real IT staff will never ask for them."},
]

TOTAL_WEIGHT = sum(item["weight"] for item in CHECKLIST)


@lru_cache(maxsize=1)
def threats() -> tuple[dict, ...]:
    """The threat library, loaded once from datasets/threats.json and checked for completeness."""
    data = json.loads((DATASETS_DIR / "threats.json").read_text(encoding="utf-8"))
    for threat in data:
        missing = REQUIRED_THREAT_FIELDS - threat.keys()
        if missing:
            raise ValueError(f"Threat {threat.get('id', '?')} is missing: {', '.join(sorted(missing))}")
    return tuple(data)


def checklist_questions() -> list[dict]:
    """The questions as shown to the user (without the advice, which comes with the result)."""
    return [{"id": q["id"], "question": q["question"], "weight": q["weight"], "lab": q["lab"]} for q in CHECKLIST]


def risk_level(score: int) -> str:
    """Low (≥ 80), Medium (50–79) or High (< 50)."""
    if score >= LOW_RISK_FROM:
        return "Low"
    if score >= MEDIUM_RISK_FROM:
        return "Medium"
    return "High"


def score_checklist(answers: dict[str, bool]) -> dict:
    """Score a completed checklist.

    ``answers`` maps every question id to True (yes, secure) or False (no).
    Returns the weighted score 0–100, the risk level, and one piece of advice
    per "no" answer, most important first.

    Raises:
        ValueError: if a question is unanswered, an id is unknown, or an answer is not True/False.
    """
    known = {item["id"] for item in CHECKLIST}
    unknown = set(answers) - known
    if unknown:
        raise ValueError(f"Unknown checklist question(s): {', '.join(sorted(unknown))}.")
    missing = known - set(answers)
    if missing:
        raise ValueError(f"Please answer every question ({len(missing)} unanswered).")
    if any(not isinstance(value, bool) for value in answers.values()):
        raise ValueError("Every answer must be yes (true) or no (false).")

    secure_weight = sum(item["weight"] for item in CHECKLIST if answers[item["id"]])
    score = round(100 * secure_weight / TOTAL_WEIGHT)
    gaps = sorted((item for item in CHECKLIST if not answers[item["id"]]),
                  key=lambda item: -item["weight"])
    level = risk_level(score)
    return {
        "score": score,
        "risk_level": level,
        "secure_count": len(CHECKLIST) - len(gaps),
        "total": len(CHECKLIST),
        "vulnerabilities": [
            {"id": item["id"], "question": item["question"], "advice": item["advice"],
             "weight": item["weight"], "lab": item["lab"]}
            for item in gaps
        ],
        "summary": {
            "Low": "Good habits — keep them up and review this checklist every few months.",
            "Medium": "Some important gaps. Fix the advice at the top of the list first.",
            "High": "Several serious gaps make an attack likely to succeed. Start with the first three items today.",
        }[level],
    }
