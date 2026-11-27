"""A short built-in list of very common passwords and password stems.

This is a basic guard, not a breach database: it catches the obvious choices
(``password123456``, ``qwertyuiop12``, ``adminadmin123``) without any network
access. A password is rejected if, lower-cased, it is in this list, or if it is
one of these words followed only by digits and punctuation.
"""

from __future__ import annotations

COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        # stems that people pad with digits or symbols to reach a length rule
        "password", "passw0rd", "p@ssword", "p@ssw0rd", "pass", "passwd", "passphrase",
        "qwerty", "qwertyuiop", "qwertyui", "qwerty123", "asdfgh", "asdfghjkl", "zxcvbn",
        "zxcvbnm", "azerty", "1q2w3e4r", "1qaz2wsx", "qazwsx", "q1w2e3r4", "abc", "abcd",
        "abcdef", "abcdefg", "abcdefgh", "abcdefghijkl", "admin", "administrator", "root",
        "toor", "user", "guest", "test", "tester", "testing", "demo", "default", "changeme",
        "letmein", "welcome", "welcome1", "login", "master", "secret", "superuser", "super",
        "iloveyou", "monkey", "dragon", "football", "baseball", "soccer", "cricket",
        "hockey", "basketball", "princess", "sunshine", "shadow", "superman", "batman",
        "starwars", "pokemon", "trustno1", "whatever", "freedom", "hello", "helloworld",
        "computer", "internet", "michael", "jennifer", "jordan", "charlie", "thomas",
        "hunter", "ranger", "buster", "killer", "summer", "winter", "spring",
        "autumn", "flower", "cookie", "chocolate", "banana", "orange", "purple", "silver",
        "golden", "diamond", "matrix", "mustang", "harley", "ginger", "pepper", "cheese",
        "love", "lovely", "loveme", "india", "bharat", "bangalore", "bengaluru", "mumbai",
        "delhi", "karnataka", "krishna", "ganesh", "sairam", "omsairam", "jaihind",
        "security", "threat", "threatdetection", "detection", "dashboard", "network",
        "firewall", "cyber", "cybersecurity", "hacker", "access", "accessgranted",
        "company", "office", "work", "student", "college", "university", "vtu",
        # full passwords from public most-common lists that already meet the length rule
        "123456789012", "1234567890123", "12345678901234", "123456123456", "111111111111",
        "000000000000", "123123123123", "987654321098", "qwertyuiop123", "qwerty123456",
        "password1234", "password12345", "password123456", "passwordpassword",
        "iloveyou1234", "abc123abc123", "1q2w3e4r5t6y", "1qaz2wsx3edc",
        "zaq12wsxcde3", "qazwsxedcrfv", "asdfghjkl123", "letmein12345", "welcome12345",
        "adminadmin12", "administrator1", "changeme1234", "default12345", "superadmin12",
        "trustno1trustno1", "monkeymonkey", "football1234", "baseball1234", "princess1234",
        "sunshine1234", "starwars1234", "pokemon12345", "dragon123456", "master123456",
        "michael12345", "computer1234", "internet1234", "helloworld12", "whatever1234",
    }
)
