"""Column schema of the UNSW-NB15 training/testing partition files.

The partition files hold 45 columns: a row id, 42 flow features, the attack
category and a binary label. Everything the pipeline knows about column names
lives here so the rest of the code never hard-codes them.
"""

from __future__ import annotations

ID_COLUMN = "id"
LABEL_COLUMN = "label"
CATEGORY_COLUMN = "attack_cat"
NORMAL_CLASS = "Normal"

CATEGORICAL_FEATURES: list[str] = ["proto", "service", "state"]

NUMERIC_FEATURES: list[str] = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl",
    "sload", "dload", "sloss", "dloss", "sinpkt", "dinpkt", "sjit", "djit",
    "swin", "stcpb", "dtcpb", "dwin", "tcprtt", "synack", "ackdat", "smean",
    "dmean", "trans_depth", "response_body_len", "ct_srv_src", "ct_state_ttl",
    "ct_dst_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm",
    "is_ftp_login", "ct_ftp_cmd", "ct_flw_http_mthd", "ct_src_ltm",
    "ct_srv_dst", "is_sm_ips_ports",
]  # fmt: skip

# TCP initial sequence numbers are random per connection. They describe no
# behaviour, so a model can only memorise them. They are excluded from training.
EXCLUDED_FEATURES: list[str] = ["stcpb", "dtcpb"]

ALL_FEATURES: list[str] = CATEGORICAL_FEATURES + NUMERIC_FEATURES
MODEL_NUMERIC_FEATURES: list[str] = [c for c in NUMERIC_FEATURES if c not in EXCLUDED_FEATURES]
MODEL_FEATURES: list[str] = CATEGORICAL_FEATURES + MODEL_NUMERIC_FEATURES

REQUIRED_COLUMNS: list[str] = ALL_FEATURES + [CATEGORY_COLUMN, LABEL_COLUMN]

# Spelling variants found across copies of the dataset, mapped to one name.
CATEGORY_ALIASES: dict[str, str] = {
    "normal": "Normal",
    "analysis": "Analysis",
    "backdoor": "Backdoor",
    "backdoors": "Backdoor",
    "dos": "DoS",
    "exploits": "Exploits",
    "fuzzers": "Fuzzers",
    "generic": "Generic",
    "reconnaissance": "Reconnaissance",
    "shellcode": "Shellcode",
    "worms": "Worms",
}

OFFICIAL_TRAIN_ROWS = 175_341
OFFICIAL_TEST_ROWS = 82_332
