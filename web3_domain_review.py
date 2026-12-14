"""Offline evidence triage for a candidate Web3 hostname.

The official hostname must be verified independently by the caller. This module
performs no DNS, HTTP, wallet or blockchain requests. Its indicators are not
proof of phishing or legitimacy.
"""

import argparse
import ipaddress
import json
import re
from urllib.parse import urlsplit


LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def hostname(value):
    """Extract and validate an ASCII DNS hostname, including punycode labels."""
    value = value.strip()
    if not value or any(ch.isspace() or ord(ch) < 32 for ch in value) or "\\" in value:
        raise ValueError("Enter a hostname or HTTP(S) URL without spaces.")
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP(S) URLs are supported.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URLs containing user credentials are not supported.")
        # Access port to validate its syntax and range, if provided.
        _ = parsed.port
        host = parsed.hostname or ""
    except ValueError as exc:
        raise ValueError("Invalid hostname or URL: " + str(exc)) from None
    if host.endswith("."):
        host = host[:-1]
    if not host.isascii():
        raise ValueError("Use the ASCII (punycode) form of internationalized hostnames.")
    host = host.lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a DNS hostname, not an IP address.")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels):
        raise ValueError("Invalid DNS hostname.")
    return host


def edit_distance(a, b):
    """Levenshtein distance, with a space-efficient dynamic program."""
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        next_row = [i]
        for j, cb in enumerate(b, 1):
            next_row.append(min(row[j] + 1, next_row[-1] + 1, row[j - 1] + (ca != cb)))
        row = next_row
    return row[-1]


def review(official_value, candidate_value):
    official = hostname(official_value)
    candidate = hostname(candidate_value)
    if candidate == official:
        relation = "exact_hostname"
    elif candidate.endswith("." + official):
        relation = "subdomain_of_supplied_official_hostname"
    else:
        relation = "outside_supplied_official_hostname"

    signals = []
    official_labels = official.split(".")
    candidate_labels = candidate.split(".")
    if any(label.startswith("xn--") for label in candidate_labels):
        signals.append({"id": "IDN_LABEL", "evidence": "One or more punycode labels are present; internationalized domains may be legitimate."})

    if relation == "outside_supplied_official_hostname":
        # A known official hostname appearing before extra domain labels is not
        # part of that official hostname's DNS subtree.
        width = len(official_labels)
        if any(candidate_labels[i:i + width] == official_labels for i in range(len(candidate_labels) - width)):
            signals.append({"id": "EMBEDDED_OFFICIAL_HOSTNAME", "evidence": "Official hostname appears as internal labels followed by additional labels."})
        brand = official_labels[1] if official_labels[0] == "www" and len(official_labels) > 2 else official_labels[0]
        if len(brand) >= 4 and not brand.startswith("xn--"):
            for label in candidate_labels[:-1]:
                if label.startswith("xn--"):
                    continue
                if brand in label.split("-"):
                    signals.append({"id": "OFFICIAL_LABEL_REUSED", "evidence": f"Candidate label '{label}' reuses official label '{brand}'."})
                    break
                distance = edit_distance(brand, label)
                if 0 < distance <= (2 if len(brand) >= 7 else 1):
                    signals.append({"id": "SIMILAR_LABEL", "evidence": f"Candidate label '{label}' differs from '{brand}' by {distance} character edit(s)."})
                    break

    return {
        "schema_version": 1,
        "official_hostname": official,
        "candidate_hostname": candidate,
        "hostname_relationship": relation,
        "observations": signals,
        "source": "Caller-provided hostnames; offline string comparison only.",
        "assessment": "Requires independent verification. No conclusion about phishing or legitimacy.",
        "limitations": [
            "The supplied official hostname must be verified independently.",
            "No DNS, RDAP, certificate, content, ownership or on-chain evidence was collected.",
            "Similarity is a triage indicator and may produce false positives or miss deceptive domains.",
            "A matching hostname or subdomain does not prove that a site is safe.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("official", help="Independently verified official hostname")
    parser.add_argument("candidate", help="Candidate hostname or HTTP(S) URL")
    args = parser.parse_args()
    try:
        report = review(args.official, args.candidate)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
