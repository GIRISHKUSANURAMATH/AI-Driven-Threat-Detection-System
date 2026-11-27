"""Synthetic flow generator in the UNSW-NB15 partition format.

FOR TESTS AND SMOKE RUNS ONLY. The values are random numbers shaped loosely
like flow features; they are not network traffic, and metrics measured on them
say nothing about real detection performance.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from . import schema

_CLASS_MIX: dict[str, float] = {
    "Normal": 0.35, "Generic": 0.22, "Exploits": 0.17, "Fuzzers": 0.10, "DoS": 0.06,
    "Reconnaissance": 0.05, "Analysis": 0.015, "Backdoor": 0.015, "Shellcode": 0.012,
    "Worms": 0.008,
}  # fmt: skip
_PROTOCOLS = ["tcp", "udp", "arp", "ospf", "icmp"]
_SERVICES = ["-", "http", "dns", "ftp", "smtp", "ssh"]
_STATES = ["FIN", "INT", "CON", "REQ"]
_FLAGS = {"is_ftp_login", "is_sm_ips_ports"}


def generate(n_rows: int, seed: int = 0) -> pd.DataFrame:
    """Return ``n_rows`` synthetic labelled flows with the partition file's columns."""
    rng = np.random.default_rng(seed)
    profile_rng = np.random.default_rng(12345)  # class profiles stay fixed across seeds
    classes = list(_CLASS_MIX)
    counts = np.maximum(10, (np.array(list(_CLASS_MIX.values())) * n_rows).astype(int))
    labels = np.repeat(classes, counts)[:n_rows] if counts.sum() >= n_rows else np.concatenate(
        [np.repeat(classes, counts), np.repeat("Normal", n_rows - counts.sum())]
    )
    rng.shuffle(labels)
    n = len(labels)
    frame = pd.DataFrame({schema.ID_COLUMN: np.arange(1, n + 1)})

    offsets = {c: profile_rng.normal(0.0, 1.0, len(schema.NUMERIC_FEATURES)) for c in classes}
    cat_bias = {c: profile_rng.dirichlet(np.ones(len(_PROTOCOLS)) * 0.6) for c in classes}
    svc_bias = {c: profile_rng.dirichlet(np.ones(len(_SERVICES)) * 0.6) for c in classes}
    state_bias = {c: profile_rng.dirichlet(np.ones(len(_STATES)) * 0.8) for c in classes}

    for name, bias, vocab in (
        ("proto", cat_bias, _PROTOCOLS),
        ("service", svc_bias, _SERVICES),
        ("state", state_bias, _STATES),
    ):
        column = np.empty(n, dtype=object)
        for cls in classes:
            mask = labels == cls
            column[mask] = rng.choice(vocab, size=int(mask.sum()), p=bias[cls])
        frame[name] = column

    for position, feature in enumerate(schema.NUMERIC_FEATURES):
        shift = np.array([offsets[c][position] for c in labels])
        if feature in _FLAGS:
            frame[feature] = (rng.random(n) < 1 / (1 + np.exp(-shift + 1.5))).astype(int)
        elif feature in ("sttl", "dttl", "swin", "dwin"):
            frame[feature] = np.clip(np.round(120 + 60 * shift + rng.normal(0, 40, n)), 0, 255)
        else:
            values = np.exp(1.0 + shift + rng.normal(0.0, 1.3, n))
            frame[feature] = np.round(values, 6) if feature in ("dur", "rate") else np.round(values)

    frame[schema.CATEGORY_COLUMN] = labels
    frame[schema.LABEL_COLUMN] = (labels != schema.NORMAL_CLASS).astype(int)
    return frame
