"""Verify agent receipts without trusting the issuer.

Checks, in order:
  1. the signature over the canonical payload, using the published public key
  2. the hash chain: each record's prev must equal sha256 of the previous file
  3. sequence numbers are contiguous from 1

Optional --gh also confirms the subject commit exists at the stated repository,
using the public GitHub API. That is a courtesy check, not part of the seal.

Usage: python3 tools/verify.py [receipts/2026-10-26.json ...] [--gh]
"""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
PUB = ROOT / "keys" / "receipt-signing.pub.pem"
PUB_PQ = ROOT / "keys" / "receipt-ml-dsa-65.pub"
PUB_HBS = ROOT / "keys" / "receipt-slh-dsa-192s.pub"


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_file(path: pathlib.Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def check_signature(payload: dict, sig_b64: str) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        msg = pathlib.Path(tmp, "msg")
        sig = pathlib.Path(tmp, "sig")
        msg.write_bytes(canonical(payload))
        sig.write_bytes(base64.b64decode(sig_b64))
        done = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(PUB), "-rawin", "-in", str(msg), "-sigfile", str(sig)],
            capture_output=True, text=True,
        )
        return done.returncode == 0


def check_pq(payload: dict, sig_b64: str) -> bool:
    """ML-DSA-65 over the same canonical bytes.

    Requires the pqcrypto package. A hybrid record whose second half cannot be
    checked is a failure, never a pass on the classical half alone.
    """
    try:
        from pqcrypto.sign import ml_dsa_65
    except ImportError as exc:
        raise SystemExit(
            "this record carries a post-quantum signature and verifying it requires pqcrypto "
            f"(pip install pqcrypto): {exc}"
        ) from exc
    if not PUB_PQ.exists():
        raise SystemExit(f"post-quantum public key missing at {PUB_PQ}")
    try:
        return ml_dsa_65.verify(PUB_PQ.read_bytes(), canonical(payload), base64.b64decode(sig_b64)) is None
    except Exception:
        return False


def check_hbs(payload: dict, sig_b64: str) -> bool:
    """SLH-DSA-SHA2-192s over the same canonical bytes. Hash-based, no lattice assumption."""
    try:
        from pqcrypto.sign import slh_dsa_sha2_192s
    except ImportError as exc:
        raise SystemExit(f"this record carries a hash-based signature and verifying it requires pqcrypto: {exc}") from exc
    if not PUB_HBS.exists():
        raise SystemExit(f"hash-based public key missing at {PUB_HBS}")
    try:
        return slh_dsa_sha2_192s.verify(PUB_HBS.read_bytes(), canonical(payload), base64.b64decode(sig_b64)) is None
    except Exception:
        return False


def check_remote(subject: dict):
    """True if the subject commit is on GitHub, False if absent, None if unknown.

    An unauthenticated 403 is a rate limit, not evidence of absence. Reporting it as
    False would put a wrong claim inside a signed receipt's audit trail.
    """
    url = f"https://api.github.com/repos/{subject['repo']}/commits/{subject['commit']}"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "agent-receipts-verify"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status == 200
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            return None
        if exc.code == 404:
            return False
        return None
    except Exception:
        return None



def main(argv: list) -> int:
    want_gh = "--gh" in argv
    paths = [pathlib.Path(a) for a in argv if not a.startswith("--")]
    if not paths:
        paths = sorted((ROOT / "receipts").glob("*.json"))
    failures = 0
    prev_digest = None
    prev_seq = 0
    for path in paths:
        env = json.loads(path.read_text(encoding="utf-8"))
        payload, sig = env["payload"], env["signature"]
        alg = sig.get("alg", "ed25519")
        ok_ed = check_signature(payload, sig["sig_b64"])
        if sig.get("pq_sig_b64") or sig.get("hbs_sig_b64"):
            ok_pq = check_pq(payload, sig["pq_sig_b64"]) if sig.get("pq_sig_b64") else None
            ok_hbs = check_hbs(payload, sig["hbs_sig_b64"]) if sig.get("hbs_sig_b64") else None
            halves = [ok_ed, ok_pq, ok_hbs]
            ok_sig = all(h for h in halves if h is not None)
            sig_detail = (f"alg={alg} ed25519={ok_ed}"
                          + (f" ml_dsa_65={ok_pq}" if ok_pq is not None else "")
                          + (f" slh_dsa_192s={ok_hbs}" if ok_hbs is not None else ""))
        else:
            ok_sig = ok_ed
            sig_detail = f"alg={alg} (classical-only record)"
        chain_ok = payload.get("prev") == prev_digest
        seq_ok = payload.get("seq") == prev_seq + 1
        extra = ""
        if want_gh:
            remote = check_remote(payload["subject"])
            extra = " commit_exists=" + ("unknown" if remote is None else str(remote))
        verdict = "OK" if (ok_sig and chain_ok and seq_ok) else "FAIL"
        if verdict == "FAIL":
            failures += 1
        print(f"{verdict} {path.name} seq={payload.get('seq')} sig={ok_sig} {sig_detail} chain={chain_ok} seq_contiguous={seq_ok}{extra}")
        prev_digest = sha256_file(path)
        prev_seq = payload.get("seq", 0)
    print(f"{len(paths)} checked, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
