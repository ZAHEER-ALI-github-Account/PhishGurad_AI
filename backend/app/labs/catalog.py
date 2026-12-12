"""
Catalog of the 13 SMIU Information Security labs and the PhishGuard AI
feature that implements each one.

Each lab has:
    number      1–13
    title       the lab manual topic
    objectives  what the student should be able to do after the lab
    feature     the working feature in PhishGuard AI
    section     the sidebar section where the feature lives
    phase       the BUILD.md phase(s) that build it
"""

LABS: list[dict] = [
    {
        "number": 1,
        "title": "Introduction to Information Security",
        "objectives": [
            "Explain the CIA Triad: confidentiality, integrity and availability",
            "Show how encryption protects confidentiality",
            "Show how hashing detects changes to data (integrity)",
            "Measure whether a service is available",
        ],
        "feature": "CIA Triad live check (AES round-trip, SHA-256 tamper test, health)",
        "section": "Overview",
        "phase": [9],
    },
    {
        "number": 2,
        "title": "Threats and Vulnerabilities",
        "objectives": [
            "Tell apart threats, vulnerabilities and risks",
            "Describe common attacks such as malware, phishing, MITM, DoS, SQLi and XSS",
            "Score a system against a vulnerability checklist",
        ],
        "feature": "Threat library + vulnerability checklist score",
        "section": "Digital Security",
        "phase": [10],
    },
    {
        "number": 3,
        "title": "Password Security and Authentication",
        "objectives": [
            "Measure password strength with entropy",
            "Compare fast hashes (MD5, SHA-256) with slow salted hashes (bcrypt, Argon2)",
            "Generate strong passwords and passphrases",
            "Implement secure login with Argon2 and account lockout",
        ],
        "feature": "Strength analyzer, hashing demo, generator, Argon2 login",
        "section": "Digital Security",
        "phase": [8],
    },
    {
        "number": 4,
        "title": "Cryptography Basics",
        "objectives": [
            "Use the reverse cipher and explain why it has no security",
            "Show that encoding is not encryption",
            "Hash data and explain one-way functions",
            "Encrypt with AES and compare symmetric with asymmetric encryption",
        ],
        "feature": "Reverse cipher, encoding ≠ encryption, hashing, AES, symmetric vs asymmetric",
        "section": "Cryptography Center",
        "phase": [1, 2, 3, 4],
    },
    {
        "number": 5,
        "title": "Caesar Cipher",
        "objectives": [
            "Encrypt and decrypt with E(x) = (x + k) mod 26",
            "Break the cipher by brute force over all 25 keys",
            "Crack it automatically with letter-frequency analysis",
        ],
        "feature": "Encrypt/decrypt, brute force, frequency-analysis crack",
        "section": "Cryptography Center",
        "phase": [1],
    },
    {
        "number": 6,
        "title": "Playfair Cipher",
        "objectives": [
            "Build the 5×5 key square from a keyword",
            "Split a message into digraphs with filler letters",
            "Apply the row, column and rectangle rules to encrypt and decrypt",
        ],
        "feature": "Encrypt/decrypt with 5×5 key square + step explanation",
        "section": "Cryptography Center",
        "phase": [1],
    },
    {
        "number": 7,
        "title": "Network Security Basics",
        "objectives": [
            "Find the hostname and IP address of a machine",
            "Resolve domain names with DNS",
            "Check which common ports are open on an allowed host",
        ],
        "feature": "Hostname/IP, DNS lookup, allow-listed port check",
        "section": "Network Security",
        "phase": [13],
    },
    {
        "number": 8,
        "title": "Firewalls",
        "objectives": [
            "Write allow/deny rules by protocol, address and port",
            "Explain first-match rule order and the default policy",
            "Simulate packets passing through a firewall",
        ],
        "feature": "Rule-based firewall simulator",
        "section": "Network Security",
        "phase": [13],
    },
    {
        "number": 9,
        "title": "Antivirus and Malware",
        "objectives": [
            "Identify files by their cryptographic hash",
            "Detect known malware by hash and the EICAR test string",
            "Spot risky extensions and packed files using entropy",
        ],
        "feature": "File hash, bad-hash match, EICAR, entropy, extension checks",
        "section": "AI Threat Scanner",
        "phase": [11],
    },
    {
        "number": 10,
        "title": "Email Security and Phishing",
        "objectives": [
            "Recognise the warning signs of phishing URLs and emails",
            "Extract features from URLs and email text",
            "Train and evaluate a machine-learning phishing classifier",
        ],
        "feature": "ML URL/email classifier + explainable rules",
        "section": "Email & URL Security",
        "phase": [12],
    },
    {
        "number": 11,
        "title": "Digital Signatures",
        "objectives": [
            "Sign and verify messages with Ed25519 and RSA-PSS",
            "Show that any change to a signed message breaks the signature",
            "Authenticate messages with HMAC",
        ],
        "feature": "Ed25519 / RSA-PSS sign & verify, tamper demo, HMAC",
        "section": "Cryptography Center",
        "phase": [3, 5],
    },
    {
        "number": 12,
        "title": "Steganography",
        "objectives": [
            "Hide a message in the least significant bits of a PNG image",
            "Reveal a hidden message and calculate image capacity",
            "Combine encryption with hiding (encrypt-then-hide)",
        ],
        "feature": "PNG LSB hide/reveal, encrypt-then-hide",
        "section": "Digital Security",
        "phase": [10],
    },
    {
        "number": 13,
        "title": "Risk Assessment and Security Policies",
        "objectives": [
            "Score risks as likelihood × impact",
            "Build a risk register and heat map",
            "Choose a treatment and write basic security policies",
        ],
        "feature": "L×I risk register, heat map, policy generator",
        "section": "Risk Assessment",
        "phase": [14],
    },
]


def get_lab(number: int) -> dict | None:
    """Return the lab with this number, or None if there is no such lab."""
    return next((lab for lab in LABS if lab["number"] == number), None)
