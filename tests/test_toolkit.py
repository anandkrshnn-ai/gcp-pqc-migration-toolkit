import os
import sys
import pytest
from unittest.mock import MagicMock, patch

# Add scanners and simulation folders to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'scanners')))
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'simulation')))

from gcp_pqc_inventory_scanner import (
    DEFAULT_MOCK_ASSETS, export_to_csv, generate_cbom, calculate_maturity_score,
    classify_algorithm, scan_kms, scan_ssl_policies, scan_certificates, get_certificate_algorithm,
)
from cirq_quantum_estimator import estimate_shors_requirements, simulate_toy_quantum_step, get_hndl_priority
from report_attester import sign_findings_report
from verify_report import verify_signed_report, load_trusted_public_key
import report_attester
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from drift_tracker import record_scan, check_for_drift, get_scan_history

def test_cbom_generation():
    cbom = generate_cbom(DEFAULT_MOCK_ASSETS)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert "components" in cbom
    assert len(cbom["components"]) > 0
    for comp in cbom["components"]:
        assert comp["type"] == "cryptographic-asset"
        assert "cryptoProperties" in comp
        assert "assetType" in comp["cryptoProperties"]

def test_pqc_findings_schema_compliance():
    # Verify mock assets match the stable Finding schema
    for asset in DEFAULT_MOCK_ASSETS:
        assert "resource_name" in asset
        assert "resource_type" in asset
        assert "algorithm" in asset
        assert "status" in asset
        assert "severity" in asset
        assert "recommendation" in asset
        assert "hndl_priority" in asset
        assert "raw_metadata" in asset
        assert asset["status"] in ["PQC_COMPLIANT", "NON_PQC_COMPLIANT"]
        assert asset["severity"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]

def test_csv_export_format():
    test_findings = [
        {
            "resource_name": "//cloudkms.googleapis.com/projects/test/locations/us-central1/keyRings/r/cryptoKeys/k",
            "resource_type": "kms.CryptoKey",
            "algorithm": "RSA_SIGN",
            "status": "NON_PQC_COMPLIANT",
            "severity": "CRITICAL",
            "recommendation": "Migrate",
            "hndl_priority": "IMMEDIATE"
        }
    ]
    csv_file = "test_export_schema.csv"
    try:
        export_to_csv(test_findings, csv_file)
        assert os.path.exists(csv_file)
    finally:
        if os.path.exists(csv_file):
            os.remove(csv_file)

def test_estimator_literature_math():
    # Test RSA scaling
    rsa_bits = 2048
    logical, physical, depth = estimate_shors_requirements(rsa_bits, is_ecc=False)
    assert logical == 2 * rsa_bits + 2
    assert physical == logical * 4900
    assert depth == rsa_bits ** 3

    # Test ECC scaling
    ecc_bits = 256
    logical_ecc, physical_ecc, depth_ecc = estimate_shors_requirements(ecc_bits, is_ecc=True)
    assert logical_ecc == int(6 * ecc_bits)
    assert physical_ecc == logical_ecc * 4000
    assert depth_ecc == int(0.5 * (ecc_bits ** 3))

def test_hndl_priority_levels():
    priority, level = get_hndl_priority(12)
    assert level == "CRITICAL"
    assert "IMMEDIATE" in priority

    priority, level = get_hndl_priority(6)
    assert level == "HIGH"
    
    priority, level = get_hndl_priority(1)
    assert level == "LOW"

def test_toy_quantum_simulation_step():
    sim_output = simulate_toy_quantum_step()
    # It will output the measurement result string or a skip message if cirq is missing
    assert isinstance(sim_output, str)

@patch("google.auth.default")
def test_real_scan_authentication_failure(mock_auth):
    # Simulate authentication failure
    mock_auth.side_effect = Exception("No credentials found")
    from gcp_pqc_inventory_scanner import run_real_scan
    with pytest.raises(SystemExit):
        run_real_scan("invalid-project")

def test_maturity_score_calculation():
    test_findings = [
        {"crypto_classification": "CLASSICAL"},
        {"crypto_classification": "NATIVE_PQC"},
        {"crypto_classification": "HYBRID"},
        {"crypto_classification": "CLASSICAL"}
    ]
    # 2 out of 4 are ready -> 50%
    score = calculate_maturity_score(test_findings)
    assert score == 50

@pytest.fixture
def attester_keys(tmp_path, monkeypatch):
    """Points the attester at throwaway key files and returns the trusted public key."""
    monkeypatch.setattr(report_attester, "KEY_PATH", str(tmp_path / "key.pem"))
    monkeypatch.setattr(report_attester, "PUB_KEY_PATH", str(tmp_path / "pub.pem"))
    return tmp_path

def test_report_attestation_success(attester_keys):
    signed_envelope = sign_findings_report(DEFAULT_MOCK_ASSETS)
    assert "payload" in signed_envelope
    assert "signature" in signed_envelope
    assert "publicKey" in signed_envelope

    trusted = load_trusted_public_key(str(attester_keys / "pub.pem"))
    assert verify_signed_report(signed_envelope, trusted) is True

def test_report_attestation_tampering(attester_keys):
    signed_envelope = sign_findings_report(DEFAULT_MOCK_ASSETS)
    # Modify payload data to simulate tampering
    signed_envelope["payload"][0]["recommendation"] = "Tampered recommendation text"

    trusted = load_trusted_public_key(str(attester_keys / "pub.pem"))
    assert verify_signed_report(signed_envelope, trusted) is False

def test_report_attestation_rejects_resigned_forgery(attester_keys):
    """A report re-signed with an attacker's key (embedded in the report) must not verify."""
    signed_envelope = sign_findings_report(DEFAULT_MOCK_ASSETS)
    trusted = load_trusted_public_key(str(attester_keys / "pub.pem"))

    forged_payload = [dict(f) for f in DEFAULT_MOCK_ASSETS]
    forged_payload[0]["status"] = "PQC_COMPLIANT"
    attacker = ed25519.Ed25519PrivateKey.generate()
    forged = {
        "payload": forged_payload,
        "signature": attacker.sign(report_attester.canonicalize_payload(forged_payload)).hex(),
        "publicKey": attacker.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
        "algorithm": "Ed25519",
    }
    assert verify_signed_report(forged, trusted) is False
    assert verify_signed_report(signed_envelope, trusted) is True

@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_private_key_written_with_0600(attester_keys):
    sign_findings_report(DEFAULT_MOCK_ASSETS)
    assert (os.stat(attester_keys / "key.pem").st_mode & 0o777) == 0o600

def test_drift_tracker_recording():
    project_id = "test-drift-project"
    test_findings = [
        {
            "resource_name": "key-1",
            "resource_type": "kms.CryptoKey",
            "algorithm": "RSA_SIGN",
            "status": "NON_PQC_COMPLIANT",
            "severity": "CRITICAL",
            "recommendation": "Migrate",
            "hndl_priority": "IMMEDIATE",
            "crypto_classification": "CLASSICAL"
        }
    ]
    scan_id = record_scan(project_id, test_findings)
    assert isinstance(scan_id, int)
    
    history = get_scan_history(project_id)
    assert len(history) > 0
    assert history[-1]["maturity_score"] == 0

def test_drift_regression_detection():
    project_id = "test-drift-project-reg"
    
    # 1. Base run (Maturity Score = 100%)
    base_findings = [
        {
            "resource_name": "key-1",
            "resource_type": "kms.CryptoKey",
            "algorithm": "ML-DSA-65",
            "status": "PQC_COMPLIANT",
            "severity": "NONE",
            "recommendation": "None",
            "hndl_priority": "LOW",
            "crypto_classification": "NATIVE_PQC"
        }
    ]
    record_scan(project_id, base_findings)
    
    # 2. Second run: downgrade asset back to classical (Maturity Score drops to 0%)
    new_findings = [
        {
            "resource_name": "key-1",
            "resource_type": "kms.CryptoKey",
            "algorithm": "RSA_2048",
            "status": "NON_PQC_COMPLIANT",
            "severity": "CRITICAL",
            "recommendation": "Migrate",
            "hndl_priority": "IMMEDIATE",
            "crypto_classification": "CLASSICAL"
        }
    ]
    
    drift_res = check_for_drift(project_id, new_findings)
    assert drift_res["drift_detected"] is True
    assert drift_res["previous_maturity_score"] == 100
    assert drift_res["new_maturity_score"] == 0
    assert "key-1" in drift_res["downgraded_assets"]

def test_remediator_policy_generation():
    from pqc_remediator import generate_remediation_plan
    import shutil
    
    test_findings = [
        {
            "resource_name": "key-1",
            "resource_type": "kms.CryptoKey",
            "algorithm": "RSA_2048",
            "status": "NON_PQC_COMPLIANT",
            "severity": "CRITICAL",
            "recommendation": "Migrate",
            "hndl_priority": "IMMEDIATE",
            "crypto_classification": "CLASSICAL"
        },
        {
            "resource_name": "policy-1",
            "resource_type": "compute.SslPolicy",
            "algorithm": "TLS_1_1",
            "status": "NON_PQC_COMPLIANT",
            "severity": "HIGH",
            "recommendation": "Upgrade",
            "hndl_priority": "HIGH",
            "crypto_classification": "CLASSICAL"
        }
    ]
    
    tmp_out = "test_remediation_out"
    try:
        generate_remediation_plan(test_findings, tmp_out)
        assert os.path.exists(os.path.join(tmp_out, "remediate_infra.tf"))
        assert os.path.exists(os.path.join(tmp_out, "remediate_org_policies.tf"))
        assert os.path.exists(os.path.join(tmp_out, "remediate.sh"))
        assert os.path.exists(os.path.join(tmp_out, "remediation_plan.md"))
        
        # Verify content highlights
        with open(os.path.join(tmp_out, "remediate_infra.tf"), "r", encoding="utf-8") as f:
            content = f.read()
            assert "google_kms_crypto_key" in content
            assert "google_compute_ssl_policy" in content
    finally:
        if os.path.exists(tmp_out):
            shutil.rmtree(tmp_out)

def test_ci_orchestrator_pr_body_formatting():
    from ci_orchestrator import format_pr_body
    
    test_findings = [
        {
            "resource_name": "//cloudkms.googleapis.com/projects/pqc-demo-project/locations/us-central1/keyRings/ring-1/cryptoKeys/legacy-key-rsa",
            "resource_type": "kms.CryptoKey",
            "algorithm": "RSA_2048",
            "status": "NON_PQC_COMPLIANT",
            "severity": "CRITICAL",
            "recommendation": "Migrate",
            "hndl_priority": "IMMEDIATE",
            "crypto_classification": "CLASSICAL"
        }
    ]
    
    pr_body = format_pr_body(test_findings)
    assert "Post-Quantum Cryptography (PQC) Auto-Remediation Plan" in pr_body
    assert "remediate_infra.tf" in pr_body
    assert "kms.CryptoKey" in pr_body
    assert "legacy-key-rsa" in pr_body


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def test_symmetric_keys_are_not_hybrid():
    assert classify_algorithm("GOOGLE_SYMMETRIC_ENCRYPTION", "kms.CryptoKey") == "SYMMETRIC"
    assert classify_algorithm("HMAC_SHA256", "kms.CryptoKey") == "SYMMETRIC"
    assert classify_algorithm("PQ_SIGN_ML_DSA_65", "kms.CryptoKey") == "NATIVE_PQC"
    assert classify_algorithm("ML_KEM_768", "kms.CryptoKey") == "NATIVE_PQC"
    assert classify_algorithm("KEM_XWING", "kms.CryptoKey") == "HYBRID"
    assert classify_algorithm("RSA_SIGN_PKCS1_2048_SHA256", "kms.CryptoKey") == "CLASSICAL"

def test_tls13_is_pqc_only_with_post_quantum_key_exchange():
    assert classify_algorithm("TLS_1_3", "compute.SslPolicy") == "CLASSICAL"
    assert classify_algorithm("TLS_1_3", "compute.SslPolicy", pq_key_exchange=True) == "HYBRID"
    assert classify_algorithm("TLS_1_2", "compute.SslPolicy", pq_key_exchange=True) == "CLASSICAL"

def test_maturity_score_excludes_symmetric_assets():
    findings = [
        {"crypto_classification": "SYMMETRIC"},
        {"crypto_classification": "NATIVE_PQC"},
        {"crypto_classification": "CLASSICAL"},
    ]
    assert calculate_maturity_score(findings) == 50
    assert calculate_maturity_score([{"crypto_classification": "SYMMETRIC"}]) == 100
    assert calculate_maturity_score([]) == 0

def test_demo_assets_have_no_symmetric_hybrid_inflation():
    for a in DEFAULT_MOCK_ASSETS:
        if "SYMMETRIC" in a["algorithm"]:
            assert a["crypto_classification"] == "SYMMETRIC"
    assert calculate_maturity_score(DEFAULT_MOCK_ASSETS) == 25


# ---------------------------------------------------------------------------
# Real scan paths (mocked GCP clients)
# ---------------------------------------------------------------------------

def _named(name):
    m = MagicMock()
    m.name = name
    return m

def _kms_key(name, algo_name, purpose="ASYMMETRIC_SIGN"):
    key = MagicMock()
    key.name = name
    key.version_template.algorithm.name = algo_name
    key.purpose.name = purpose
    key.primary.name = name + "/cryptoKeyVersions/1"
    return key

def test_scan_kms_uses_request_form_and_finds_keys():
    pytest.importorskip("google.cloud.kms_v1")
    client = MagicMock()
    client.list_locations.return_value = [_named("projects/p/locations/us")]
    client.list_key_rings.return_value = [_named("projects/p/locations/us/keyRings/r")]
    client.list_crypto_keys.return_value = [
        _kms_key("projects/p/locations/us/keyRings/r/cryptoKeys/rsa", "RSA_SIGN_PKCS1_2048_SHA256"),
        _kms_key("projects/p/locations/us/keyRings/r/cryptoKeys/aes", "GOOGLE_SYMMETRIC_ENCRYPTION", "ENCRYPT_DECRYPT"),
        _kms_key("projects/p/locations/us/keyRings/r/cryptoKeys/pq", "PQ_SIGN_ML_DSA_65"),
    ]
    errors = []
    with patch("google.cloud.kms_v1.KeyManagementServiceClient", return_value=client):
        findings = scan_kms("p", errors)

    client.list_locations.assert_called_once_with(request={"name": "projects/p"})
    assert errors == []
    by_class = {f["resource_name"].split("/")[-1]: f for f in findings}
    assert by_class["rsa"]["crypto_classification"] == "CLASSICAL"
    assert by_class["rsa"]["status"] == "NON_PQC_COMPLIANT"
    assert by_class["aes"]["crypto_classification"] == "SYMMETRIC"
    assert by_class["aes"]["status"] == "PQC_COMPLIANT"
    assert by_class["pq"]["crypto_classification"] == "NATIVE_PQC"

def test_scan_kms_surfaces_location_errors(capsys):
    pytest.importorskip("google.cloud.kms_v1")
    client = MagicMock()
    client.list_locations.side_effect = TypeError("bad call")
    errors = []
    with patch("google.cloud.kms_v1.KeyManagementServiceClient", return_value=client):
        findings = scan_kms("p", errors)
    assert findings == []
    assert len(errors) == 1 and "bad call" in errors[0]
    assert "bad call" in capsys.readouterr().err

def test_scan_kms_surfaces_api_errors_per_location():
    pytest.importorskip("google.cloud.kms_v1")
    from google.api_core.exceptions import PermissionDenied
    client = MagicMock()
    client.list_locations.return_value = [_named("projects/p/locations/us")]
    client.list_key_rings.side_effect = PermissionDenied("no access")
    errors = []
    with patch("google.cloud.kms_v1.KeyManagementServiceClient", return_value=client):
        assert scan_kms("p", errors) == []
    assert len(errors) == 1 and "no access" in errors[0]

def test_scan_kms_client_creation_failure_is_recorded():
    pytest.importorskip("google.cloud.kms_v1")
    errors = []
    with patch("google.cloud.kms_v1.KeyManagementServiceClient", side_effect=RuntimeError("no creds")):
        assert scan_kms("p", errors) == []
    assert errors and "no creds" in errors[0]

def _ssl_policy(name, tls, pq):
    p = MagicMock()
    p.name = name
    p.min_tls_version = tls
    p.post_quantum_key_exchange = pq
    p.profile = "RESTRICTED"
    p.custom_features = []
    return p

def test_scan_ssl_policies_requires_pq_key_exchange_enabled():
    pytest.importorskip("google.cloud.compute_v1")
    client = MagicMock()
    client.list.return_value = [
        _ssl_policy("tls13-plain", "TLS_1_3", "DEFAULT"),
        _ssl_policy("tls13-pq", "TLS_1_3", "ENABLED"),
        _ssl_policy("tls11", "TLS_1_1", ""),
    ]
    errors = []
    with patch("google.cloud.compute_v1.SslPoliciesClient", return_value=client):
        findings = scan_ssl_policies("p", errors)
    assert errors == []
    by_name = {f["resource_name"].split("/")[-1]: f for f in findings}
    assert by_name["tls13-plain"]["crypto_classification"] == "CLASSICAL"
    assert by_name["tls13-pq"]["crypto_classification"] == "HYBRID"
    assert by_name["tls13-pq"]["status"] == "PQC_COMPLIANT"
    assert by_name["tls11"]["crypto_classification"] == "CLASSICAL"

def test_scan_ssl_policies_surfaces_errors():
    pytest.importorskip("google.cloud.compute_v1")
    client = MagicMock()
    client.list.side_effect = RuntimeError("boom")
    errors = []
    with patch("google.cloud.compute_v1.SslPoliciesClient", return_value=client):
        assert scan_ssl_policies("p", errors) == []
    assert errors and "boom" in errors[0]

def _make_pem(kind):
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa, ec
    key = rsa.generate_private_key(65537, 3072) if kind == "rsa" else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()

def test_get_certificate_algorithm_parses_pem():
    assert get_certificate_algorithm(_make_pem("rsa")) == "RSA_3072"
    assert get_certificate_algorithm(_make_pem("ec")) == "ECDSA_secp256r1"
    assert get_certificate_algorithm("") == "UNKNOWN"
    with pytest.raises(ValueError):
        get_certificate_algorithm("-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----")

def test_scan_certificates_uses_real_algorithm():
    pytest.importorskip("google.cloud.certificate_manager_v1")
    def cert(name, pem):
        c = MagicMock()
        c.name = name
        c.pem_certificate = pem
        c.description = ""
        c.scope.name = "DEFAULT"
        return c
    client = MagicMock()
    client.list_certificates.return_value = [
        cert("projects/p/locations/global/certificates/rsa", _make_pem("rsa")),
        cert("projects/p/locations/global/certificates/ec", _make_pem("ec")),
        cert("projects/p/locations/global/certificates/pending", ""),
    ]
    errors = []
    with patch("google.cloud.certificate_manager_v1.CertificateManagerClient", return_value=client):
        findings = scan_certificates("p", errors)
    assert errors == []
    algos = {f["resource_name"].split("/")[-1]: f["algorithm"] for f in findings}
    assert algos == {"rsa": "RSA_3072", "ec": "ECDSA_secp256r1", "pending": "UNKNOWN"}

def test_scan_certificates_surfaces_errors():
    pytest.importorskip("google.cloud.certificate_manager_v1")
    client = MagicMock()
    client.list_certificates.side_effect = RuntimeError("cert api down")
    errors = []
    with patch("google.cloud.certificate_manager_v1.CertificateManagerClient", return_value=client):
        assert scan_certificates("p", errors) == []
    assert errors and "cert api down" in errors[0]

def test_main_exits_nonzero_when_scan_has_errors(tmp_path, monkeypatch):
    import gcp_pqc_inventory_scanner as scanner
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["gcp-pqc-scan", "--project", "p"])

    def fake_scan(project_id, errors=None):
        errors.append("KMS list failed")
        return []
    monkeypatch.setattr(scanner, "run_real_scan", fake_scan)
    with pytest.raises(SystemExit) as exc:
        scanner.main()
    assert exc.value.code == 2
    assert not os.path.exists(tmp_path / "pqc_drift_history.db")  # incomplete scans are not recorded


# ---------------------------------------------------------------------------
# Remediation generator and CI orchestrator
# ---------------------------------------------------------------------------

def test_remediator_uses_scanned_project_and_valid_flags(tmp_path):
    from pqc_remediator import generate_remediation_plan
    findings = [
        {
            "resource_name": "//cloudkms.googleapis.com/projects/acme-prod/locations/europe-west1/keyRings/main-ring/cryptoKeys/sign-key",
            "resource_type": "kms.CryptoKey", "algorithm": "RSA_SIGN_PKCS1_2048_SHA256",
            "status": "NON_PQC_COMPLIANT", "crypto_classification": "CLASSICAL",
        },
        {
            "resource_name": "//compute.googleapis.com/projects/acme-prod/global/sslPolicies/old-tls",
            "resource_type": "compute.SslPolicy", "algorithm": "TLS_1_1",
            "status": "NON_PQC_COMPLIANT", "crypto_classification": "CLASSICAL",
        },
        {
            "resource_name": "//compute.googleapis.com/projects/acme-prod/global/sslPolicies/older-tls",
            "resource_type": "compute.SslPolicy", "algorithm": "TLS_1_0",
            "status": "NON_PQC_COMPLIANT", "crypto_classification": "CLASSICAL",
        },
    ]
    generate_remediation_plan(findings, str(tmp_path))
    sh = (tmp_path / "remediate.sh").read_text()
    infra = (tmp_path / "remediate_infra.tf").read_text()
    org = (tmp_path / "remediate_org_policies.tf").read_text()

    assert "--algorithm" not in sh
    assert "--keyring=main-ring" in sh and "--location=europe-west1" in sh and "--project=acme-prod" in sh
    assert "pqc-demo-project" not in sh + infra + org
    assert "ring-1" not in sh + infra + org
    assert "projects/acme-prod/locations/europe-west1/keyRings/main-ring" in infra
    assert 'profile         = "RESTRICTED"' in infra and "MODERN" not in infra
    assert "--profile=RESTRICTED" in sh and "--post-quantum-key-exchange=ENABLED" in sh
    # One list-style org policy per project, allowing every remediated SSL policy
    assert org.count('resource "google_org_policy_policy"') == 1
    assert "allowed_values" in org and 'enforce = "TRUE"' not in org
    assert "pqc-compat-old-tls" in org and "pqc-compat-older-tls" in org

def test_ci_orchestrator_force_adds_ignored_remediation_dir(monkeypatch):
    import ci_orchestrator
    calls = []
    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return MagicMock(returncode=0)
    monkeypatch.setattr(ci_orchestrator.subprocess, "run", fake_run)
    monkeypatch.chdir(os.path.dirname(__file__))  # any dir; body file is created and removed here
    ci_orchestrator.execute_git_workflow("remediation", [])
    assert ["git", "add", "-f", "remediation"] in calls

def test_gitignore_covers_generated_artifacts():
    root = os.path.join(os.path.dirname(__file__), "..")
    with open(os.path.join(root, ".gitignore"), encoding="utf-8") as f:
        ignored = f.read().splitlines()
    assert "remediation/" in ignored
    assert "pr_body.md" in ignored and "*.egg-info/" in ignored
