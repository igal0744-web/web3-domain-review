# Web3 Domain Review

An initial, offline Python prototype for analysts investigating possible website impersonation in Web3 communities. The tool compares a candidate hostname with an independently verified official hostname and returns structured observations for human review.

## Quick start

Python 3.12 is recommended. The prototype uses only Python's standard library; it needs no API credentials or network access.

```bash
python3 web3_domain_review.py ethereum.example ethereum.example.other.example
```

Both domains in this example are fictional. The tool reports that the candidate is outside the supplied official hostname and highlights the official hostname embedded inside a longer hostname. See [example_report.json](example_report.json) for the expected output.

## Tests

```bash
python3 -m unittest test_web3_domain_review -v
```

Eight unit tests cover exact hostname matches, true subdomains, embedded hostnames, label similarity, reused labels, punycode indicators, invalid input and uncertainty when no indicators are present.

## Scope and limitations

- Official hostnames are provided and verified independently by the analyst.
- The tool accepts DNS hostnames and HTTP(S) URLs. Internationalized hostnames must use their ASCII/punycode representation.
- All comparisons are local. The current prototype does not query DNS, RDAP, certificates, threat feeds, websites, wallets or blockchains.
- A similarity indicator is not proof of phishing. Matching a hostname does not establish that a site is safe.

## Roadmap

Planned work includes passive public DNS, registration and certificate evidence, source provenance and analyst-friendly reporting for Ethereum project domain research. These capabilities are not implemented in this demonstration. The focus is on evidence that can be reviewed and reproduced, with explicit uncertainty.

## Project background

Developed as a focused prototype within the broader OSINT Agent project. Portfolio: https://sites.google.com/view/osintagency
