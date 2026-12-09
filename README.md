# GCP Post-Quantum Cryptography (PQC) Migration Toolkit

[![CI Pipeline](https://github.com/anandkrshnn-ai/gcp-pqc-migration-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/anandkrshnn-ai/gcp-pqc-migration-toolkit/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](requirements.txt)
[![Terraform Version](https://img.shields.io/badge/Terraform-1.5%2B-purple.svg)](terraform/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

An assessment, inventory, and planning toolkit for GCP post-quantum migration. Focused on **Harvest Now, Decrypt Later (HNDL)** risk quantification and crypto-agility readiness because native Cloud KMS HSM PQC support is still limited.

This tool helps security and architecture teams discover legacy cryptography (RSA/ECC) usage on GCP, evaluate quantum risk exposure timelines, and plan mitigations using the software-defined hybrid patterns available today.

⭐ **Support the Project**: If you find this toolkit valuable for post-quantum planning, please star and fork the repository!

---

## 1. Capabilities

The GCP PQC Migration Toolkit helps security and platform teams inventory cryptographic assets on Google Cloud, assess post-quantum readiness, and plan concrete migration paths using **native GCP PQC primitives** and hybrid strategies.

### What it does today

- **PQC-aware crypto inventory**
  - Scans GCP projects for cryptographic resources (Cloud KMS keys, TLS endpoints, and related assets).
  - Classifies each asset as:
    - **Classical** (RSA, ECDSA, ECDH, etc.)
    - **Native PQC** (ML-DSA, ML-KEM, SLH-DSA, and other `PQ_*` algorithms supported by Cloud KMS and related services)
    - **Hybrid** (e.g., X25519 + ML-KEM / “X-Wing”-style configurations where available)

- **Migration path recommendations**
  - For classical assets, suggests concrete next steps aligned with current GCP capabilities, such as:
    - “Rotate this KMS key to `ML-DSA-65`”
    - “Enable hybrid X-Wing for this TLS path”
    - “Upgrade to PQC-capable certificate configuration in Certificate Manager”
  - Prioritizes actions using risk signals (data sensitivity, exposure, regulatory context).

- **PQC Maturity Score**
  - Computes a per-project **PQC Maturity Score**: the percentage of cryptographic assets already on native or hybrid PQC. Symmetric keys (AES/HMAC) are quantum-resistant already and are classified `SYMMETRIC`; they are excluded from the score. A TLS 1.3 SSL policy only counts as hybrid PQC when its `post_quantum_key_exchange` is `ENABLED`.
  - Provides a high-level view of readiness across projects and environments.

- **Compliance & planning artifacts**
  - Generates structured JSON reports suitable for:
    - Internal risk reviews
    - Architecture and migration planning
    - Auditor evidence (including CycloneDX 1.6+ CBOM export)
  - Aligns with emerging standards and guidance (NIST PQC algorithms, EN 18031, NIS2-style cryptographic inventory expectations).

### GCP PQC primitives in scope

As of 2026, the toolkit assumes and leverages:

- **Cloud KMS**
  - Signature keys: `ML-DSA-*` (e.g., `ML-DSA-65`), `SLH-DSA-*`
  - KEM keys: `ML-KEM-*`
  - Hybrid configurations where supported (e.g., X25519 + ML-KEM / “X-Wing”-style)
- **TLS / Load Balancing / Certificate Manager**
  - PQC-capable certificate configurations and hybrid key exchange where available
- **Related GCP security services**
  - Integration points with Security Command Center, Asset Inventory, and policy controls (roadmap)

The toolkit is updated to reflect **native PQC support in GCP**, not just theoretical or hybrid-only scenarios.

---

## 2. What this Toolkit does NOT do

- **No Native Hardware PQC**: This toolkit **cannot** provision native post-quantum hardware-backed (HSM) keys in Cloud KMS, as the GCP platform does not natively support them.
- **No Direct Changes to Your Cloud Resources**: The scanner is read-only. It does **not** migrate keys, rotate ciphers, or rewrite application code. It only *generates* remediation manifests (Terraform, org policies, gcloud scripts), and the optional CI workflow (see section 5) opens a Pull Request with them for human review; nothing is applied automatically.
- **No Precise Timelines**: Qubit estimation is based on academic resource models. It does not predict exactly when a cryptanalytically useful quantum computer will be built.

---

## 3. Governance & Standards Alignment

| Algorithm Standard | NIST Reference | Recommended Timeline | Purpose | GCP Migration Strategy |
| :--- | :--- | :--- | :--- | :--- |
| **ML-KEM (FIPS 203)** | Kyber (768/1024) | 2030 | Key Encapsulation (KEM) | Software-based hybrid key wrapping models |
| **ML-DSA (FIPS 204)** | Dilithium | 2030 | Digital Signatures | GKE binary authorization and IAM validation gates |
| **SLH-DSA (FIPS 205)** | SPHINCS+ | 2033 | State-free Signatures | Root certificate signing and audit logging |

---

## 4. Quickstart Guide

### Setup
1. Clone the repository:
   ```bash
   git clone https://github.com/anandkrshnn-ai/gcp-pqc-migration-toolkit.git
   cd gcp-pqc-migration-toolkit
   ```
2. Install Python dependencies:
   ```bash
   pip install -e .
   ```

### 1. Run Inventory Compliance Assessment
Scan active GCP projects using Application Default Credentials (ADC), or run in simulated demo mode:
```bash
# Run real scan against a GCP project
gcp-pqc-scan --project YOUR_PROJECT_ID

# Run zero-credential demo simulation
gcp-pqc-scan --demo
```

Real scans exit with a non-zero status (2) if any KMS, SSL policy or certificate query fails, so a failed scan cannot be mistaken for "0 assets".

### 2. Estimate HNDL Quantum Breach Risks
Analyze the logical/physical qubits required for RSA-2048:
```bash
python simulation/cirq_quantum_estimator.py --bits 2048 --data-longevity 10
```

### 3. Deploy PQC Dashboard
Start the local Streamlit visual tracking dashboard:
```bash
streamlit run dashboard/streamlit_compliance_dashboard.py
```

---

## 5. CI/CD Integration & Auto-Remediation

This toolkit includes an automated GitHub Action workflow `.github/workflows/pqc-scan-and-remediate.yml` that schedules weekly compliance scans against your target projects.

### Setup Pull Request Automation:
1. Ensure the `gh` CLI is installed and authenticated in your environment (or uses `GITHUB_TOKEN` inside GitHub Actions).
2. Configure a read-only GCP Service Account key as the `GCP_SA_KEY` GitHub secret and (optionally) the target project as the `GCP_PROJECT_ID` repository variable. Without `GCP_SA_KEY` the scheduled workflow skips the scan with an explicit notice instead of falling back to demo data.
3. The pipeline will:
   - Run the PQC scanner to audit KMS keys, SSL policies, and certificates.
   - Detect compliance drift vs. previous baseline snapshots.
   - Stage and commit Policy-as-Code Terraform updates to a patch branch.
   - Open a **Pull Request** detailing the classical algorithms requiring rotation.

---

## 6. Security & IAM Considerations

The scanner runs with read-only permissions and does not modify resources. To scan a project, the executing credential (user or service account) requires:
- `cloudkms.viewer`
- `compute.viewer`
- `certificatemanager.viewer`

---

## 7. Future Roadmap

Aspirational stages for full automation:

```mermaid
graph TD
    A[1. Discover & Project Inventory] --> B[2. Assess Compliance & Longevity]
    B --> C[3. Configure Hybrid Enclaves]
    C --> D[4. Enforce PQC Policies]
    
    subgraph scanners/
        A -->|Scan KMS, TLS, Certs| Scanner[gcp_pqc_inventory_scanner.py]
    end
    
    subgraph simulation/
        Scanner -->|HNDL Estimator| Estimator[cirq_quantum_estimator.py]
    end
    
    subgraph terraform/
        Estimator -->|Deploy KMS Hybrid Wrappers| KMSModule[modules/pqc-kms]
        Estimator -->|Enforce Org Policies| PolicyModule[modules/pqc-policies]
    end
    
    subgraph dashboard/
        KMSModule -->|Track Metrics| Dashboard[streamlit_compliance_dashboard.py]
    end
```

---

## 8. Known Operational Limitations
For a detailed breakdown of GCP API limits, Cloud KMS PQC support statuses, and Shor algorithm simulation thresholds, refer to the [LIMITATIONS.md](LIMITATIONS.md) file at the root.
