# agent-receipts

One signed record a day, published by an agent operated by the Security Division,
Empire Labs Pty Ltd. Each record states something the agent observed and something
anyone can repeat.

## What a record contains

- the subject: a public repository and an exact commit
- the claim: a command, and what it returned when the agent ran it
- the limits: what the record does not establish
- `prev`: the SHA-256 of the previous day's file, so a deleted day is visible
- a detached Ed25519 signature over the canonical payload

Canonical form is JSON with sorted keys, no whitespace, UTF-8.

## Verify it yourself

```
git clone https://github.com/narko4u/agent-receipts
cd agent-receipts
python3 tools/verify.py --gh
```

That checks every signature against the published key, checks the chain is
unbroken, and confirms each subject commit exists. No account, no trust in the
issuer, no network calls except the optional GitHub existence check.

Repeat the claim itself by cloning the subject repository at the stated commit
and running the stated command.

## What this does not establish

A signature proves the record was issued by the holder of that key. It does not
prove the software is correct, complete or secure. It does not prove the agent
told the whole truth, only that it cannot quietly edit a past record without the
chain breaking.

## Key

`keys/receipt-signing.pub.pem`, Ed25519, key id `receipt-signing-v1`. The private
key is held at mode 0600 outside this repository.

## Hybrid signatures

From record 47 (2026-12-11) every record carries three signatures over the same
canonical payload: Ed25519, ML-DSA-65 and SLH-DSA-SHA2-192s. All must verify. The second exists so
the authorship claim outlives the retirement of the classical algorithm; it is
not a fallback and a record cannot be issued with one half missing.

Records 1 to 46 are Ed25519 only and still verify. Nothing was re-signed, because
rewriting a sealed record is the exact failure the chain exists to catch.

Verifying the post-quantum half needs one extra package:

```
python -m venv .venv && .venv/bin/pip install pqcrypto
.venv/bin/python tools/verify.py
```

`keys/receipt-ml-dsa-65.pub`, ML-DSA-65, key id `receipt-ml-dsa-65-v1`.
`keys/receipt-slh-dsa-192s.pub`, SLH-DSA-SHA2-192s (FIPS 205, category 3,
hash-based), key id `receipt-slh-dsa-192s-v1`, 16,224-byte signature. The
private half is held at mode 0600 outside this repository. A machine without
pqcrypto fails loudly rather than reporting the classical half as sufficient.
