"""Build, sign and chain an agent receipt.

The signing keys live outside the repository, at ~/.hermes/keys/
(receipt-signing.pem for Ed25519, receipt-ml-dsa-65.key for ML-DSA-65, both 0600).
Only the public halves are published under keys/. Signed bytes are the canonical
JSON of the payload: sorted keys, no whitespace, UTF-8.

Every record carries two signatures over the same bytes: Ed25519, which a stranger
can check with openssl alone, and ML-DSA-65, so the authorship claim survives the
retirement of the classical algorithm. Both must verify. Neither is a fallback for
the other.
"""
import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
KEY = pathlib.Path(os.environ.get("RECEIPT_KEY", str(pathlib.Path.home() / ".hermes/keys/receipt-signing.pem")))
KEY_PQ = pathlib.Path(os.environ.get("RECEIPT_PQ_KEY", str(pathlib.Path.home() / ".hermes/keys/receipt-ml-dsa-65.key")))
KEY_HBS = pathlib.Path(os.environ.get("RECEIPT_HBS_KEY", str(pathlib.Path.home() / ".hermes/keys/receipt-slh-dsa-192s.key")))
KEY_ID = "receipt-signing-v1"
KEY_PQ_ID = "receipt-ml-dsa-65-v1"
KEY_HBS_ID = "receipt-slh-dsa-192s-v1"
ALG = "ed25519+ml-dsa-65+slh-dsa-192s"


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sign(payload: dict) -> str:
    data = canonical(payload)
    with tempfile.TemporaryDirectory() as tmp:
        msg = pathlib.Path(tmp, "msg")
        sig = pathlib.Path(tmp, "sig")
        msg.write_bytes(data)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(KEY), "-rawin", "-in", str(msg), "-out", str(sig)],
            check=True, capture_output=True,
        )
        return base64.b64encode(sig.read_bytes()).decode("ascii")


def sign_pq(payload: dict) -> str:
    """ML-DSA-65 over the same canonical bytes. Fails closed: no silent downgrade."""
    try:
        from pqcrypto.sign import ml_dsa_65
    except ImportError as exc:  # pragma: no cover - environment guard
        raise SystemExit(
            "hybrid signing requires the pqcrypto package (run inside .venv); refusing to issue a "
            f"classical-only record: {exc}"
        ) from exc
    if not KEY_PQ.exists():
        raise SystemExit(f"ML-DSA signing key missing at {KEY_PQ}; refusing to issue a classical-only record")
    signature = ml_dsa_65.sign(KEY_PQ.read_bytes(), canonical(payload))
    return base64.b64encode(signature).decode("ascii")


def sign_hbs(payload: dict) -> str:
    """SLH-DSA-SHA2-192s over the same canonical bytes.

    A hash-based signature rests on no structured assumption, so it survives a break
    in the lattice problems ML-DSA depends on. Same category as ML-DSA-65, larger
    signature, and at one record a day the cost is irrelevant.
    """
    try:
        from pqcrypto.sign import slh_dsa_sha2_192s
    except ImportError as exc:  # pragma: no cover - environment guard
        raise SystemExit(f"hash-based signing requires pqcrypto: {exc}") from exc
    if not KEY_HBS.exists():
        raise SystemExit(f"SLH-DSA signing key missing at {KEY_HBS}; refusing to issue a partial record")
    return base64.b64encode(slh_dsa_sha2_192s.sign(KEY_HBS.read_bytes(), canonical(payload))).decode("ascii")


def receipts() -> list:
    return sorted((ROOT / "receipts").glob("*.json"))


def last() -> tuple:
    files = receipts()
    if not files:
        return None, None
    newest = files[-1]
    raw = newest.read_bytes()
    return json.loads(raw)["payload"], sha256_bytes(raw)


def append(payload: dict) -> pathlib.Path:
    payload = dict(payload)
    prev_payload, prev_digest = last()
    payload["seq"] = (prev_payload["seq"] + 1) if prev_payload else 1
    payload["prev"] = prev_digest
    payload.setdefault("issued_at", dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    envelope = {
        "payload": payload,
        "signature": {
            "alg": ALG,
            "key_id": KEY_ID,
            "sig_b64": sign(payload),
            "pq_alg": "ml-dsa-65",
            "pq_key_id": KEY_PQ_ID,
            "pq_sig_b64": sign_pq(payload),
            "hbs_alg": "slh-dsa-sha2-192s",
            "hbs_key_id": KEY_HBS_ID,
            "hbs_sig_b64": sign_hbs(payload),
        },
    }
    day = payload["issued_at"][:10]
    out = ROOT / "receipts" / f"{day}.json"
    out.write_text(json.dumps(envelope, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return out
