# pqscope

[![ci](https://github.com/xuange-hu/pqscope/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/pqscope/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)


**English** · [简体中文](README_CN.md)

> Post-quantum migration · zero dependencies · evidence-first · text and JSON
> come from the same `Report`

## What it answers

Where in this codebase is RSA / ECDSA / DH still used, **which of those uses is
long-lived**, and what does NIST replace each one with? FIPS 203 and 204 are
final; the engineering problem left is not choosing an algorithm, it is finding
the call sites and agreeing on an order.

`pqscope` produces that order: a per-line exposure score, an NIST mapping, and a
single `agility score` for the tree so a migration plan has a before and after.

## Why this exists

"No post-quantum readiness" is not actionable. "Fourteen RSA call sites, three of
them signing a long-lived certificate, worst first" is. The tool exists to turn
the first sentence into the second without requiring a scanner that parses
Python, Go, Java and C.

## Install

```bash
git clone https://github.com/xuange-hu/pqscope
cd pqscope
pip install -e .
pqscope --help
```

No install needed: `python -m pqscope` works from the checkout.

## Three steps

```bash
python -m pqscope demo --dir demo-out              # 1. a file that is wrong on purpose
python -m pqscope scan ./src --fail-on high         # 2. audit your own tree
python -m pqscope demo --format json                # 3. same report, structured
```

Step 1 prints this (measured on this machine; `exposure` is a heuristic):

```text
pqscope report
  files scanned : 1
  findings      : 3  agility score: 43/100
  [critical] PQ001 tls.py:2 RSA+long_lived_key exposure=7
             -> ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204) [FIPS 203/204]
             evidence: key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  [critical] PQ002 tls.py:4 ECDSA/ECC+long_lived_key exposure=7
             -> ML-DSA-65 (FIPS 204) [FIPS 204]
             evidence: sig = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
  [high    ] PQ001 tls.py:1 RSA exposure=5
             -> ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204) [FIPS 203/204]
             evidence: from cryptography.hazmat.primitives.asymmetric import rsa
  note: exposure is a heuristic (algorithm risk + long-lived key + external surface), not a CVE score
```

`+long_lived_key` lifts 5 to 7: the same RSA call is a smaller problem in a
one-shot session than in a certificate that has to stay valid for years. The
score is a **sorting device**, not a compliance statement.

## Rules

| id | severity | what it matches |
| --- | --- | --- |
| PQ001 | critical | `RSA` usage, with key size when it is on the same line |
| PQ002 | critical | `ECDSA` / `secp256r1` / `P-256` / `prime256v1` |
| PQ003 | high | `ECDH` / Diffie-Hellman key agreement |
| PQ004 | medium | `MD5` / `SHA-1` digests |
| PQ005 | medium | `DES` / `3DES` / legacy cipher APIs |

A finding that also matches a long-lived context (certificate, keystore, signing
key) gets `+long_lived_key` and two extra points of exposure.

## Text and JSON are the same report

`--format text` (default) is for a human, `--format json` for a pipeline; both
render one `Report`, so counts and rule ids cannot disagree.
`--fail-on critical|high|medium|low|none` decides the exit code and defaults to
`none` — a first run over an existing tree should show you the shape of the
problem, not fail your shell.

## Configuration

`config/example.yaml` lists what is tunable (ignore paths, long-lived markers,
score weights). The tool itself has no dependencies; the file documents the
dimensions rather than requiring them.

## Verify it

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- every test passes (8 in this repository)
- text and JSON agree on finding count and rule ids
- the demo is reproducible in a clean directory and prints real evidence lines
- empty input must produce a visible note — "no findings" is not "not affected"

## Design rules

1. **Evidence you can re-check.** Every conclusion carries a line number and the
   exact text that triggered it.
2. **Silence is failure.** With no hits the report states its detection boundary.
3. **Fail wide, not silent.** A parse error is an error with a message.

## Roadmap

Parse certificate chains and TLS configuration instead of regexing source;
consume an SBOM to produce a cryptographic dependency inventory; export to a
crypto-agility dashboard.

## License

MIT · xuange-hu

## Same fleet

Single-purpose tools are useful alone and a process together:
[seclint](https://github.com/xuange-hu/seclint) dispatches files by name to ten
auditors and merges their SARIF into one report, marking lines where two engines
that share no code object to the same place.

The rest: `entropy-lens`, `jwt-forensics`, `gitscrub`, `constant-time-audit`,
`blast-radius`, `attest-chain`, `policy-ce-engine`, `prompt-inject-lint` /
`mnemovet`, `sbom-poison-diff`, `pqscope`, `ctwatch`, `bpfwarden`,
`workflowlint`.

Full index: [@xuange-hu](https://github.com/xuange-hu).