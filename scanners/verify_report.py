import argparse
import json
import sys
import os
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

def load_trusted_public_key(path: str) -> ed25519.Ed25519PublicKey:
    """Loads a trusted Ed25519 public key from a PEM file obtained out-of-band from the signer."""
    with open(path, "rb") as f:
        key = serialization.load_pem_public_key(f.read())
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise ValueError("Trusted public key is not an Ed25519 key")
    return key

def verify_signed_report(signed_envelope: dict, trusted_public_key: ed25519.Ed25519PublicKey) -> bool:
    """Verifies the Ed25519 signature of the compliance report envelope.

    The signature is checked against ``trusted_public_key`` supplied by the caller. The
    ``publicKey`` embedded in the envelope is never trusted, since anyone who edits a report
    can re-sign it with their own key and embed that key.
    """
    try:
        findings = signed_envelope["payload"]
        signature_hex = signed_envelope["signature"]
        algo = signed_envelope.get("algorithm", "Ed25519")
    except KeyError as e:
        print(f"[Error] Invalid signed report structure: Missing field {e}", file=sys.stderr)
        return False

    if algo != "Ed25519":
        print(f"[Error] Unsupported attestation algorithm: {algo}", file=sys.stderr)
        return False

    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError as e:
        print(f"[Error] Invalid hex formatting in signature: {e}", file=sys.stderr)
        return False

    public_key = trusted_public_key

    # Canonicalize payload for matching deterministic representation
    # Deterministic JSON serialization
    canonical_data = json.dumps(findings, sort_keys=True, separators=(',', ':')).encode('utf-8')

    try:
        public_key.verify(signature, canonical_data)
        return True
    except InvalidSignature:
        return False

def main():
    parser = argparse.ArgumentParser(description="Verify a signed PQC compliance report against a trusted public key.")
    parser.add_argument("report", nargs="?", default="pqc_compliance_report.signed.json", help="Path to the signed report JSON.")
    parser.add_argument("--pubkey", required=True, help="Path to the trusted Ed25519 public key PEM (e.g. pqc_attestation_pub.pem), obtained out-of-band.")
    args = parser.parse_args()
    report_path = args.report

    if not os.path.exists(report_path):
        print(f"[Error] Signed report file '{report_path}' not found.", file=sys.stderr)
        sys.exit(1)

    try:
        trusted_key = load_trusted_public_key(args.pubkey)
    except Exception as e:
        print(f"[Error] Failed to load trusted public key '{args.pubkey}': {e}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(report_path, "r", encoding="utf-8") as f:
            signed_envelope = json.load(f)
    except Exception as e:
        print(f"[Error] Failed to read signed JSON report: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Verifying cryptographic signature on: {report_path}")
    is_valid = verify_signed_report(signed_envelope, trusted_key)
    
    if is_valid:
        print("[SUCCESS] Cryptographic Signature: VALID. Report contents are untampered and verified.")
        sys.exit(0)
    else:
        print("[ERROR] Cryptographic Signature: INVALID. Report contents have been tampered with or modified!", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
