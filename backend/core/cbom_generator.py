import uuid
import json
from datetime import datetime, UTC
from core.models import ScanReport

class CBOMGenerator:
    """Generates a CycloneDX 1.5 compliant CBOM from a ScanReport."""
    
    @staticmethod
    def generate_json(report: ScanReport) -> str:
        # 1. Base CycloneDX Metadata
        cbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(UTC).isoformat(),
                "tools": {
                    "components": [{
                        "type": "application",
                        "author": "Team CySec Guys",
                        "name": "QuantumShield Scanner",
                        "version": "1.0.0"
                    }]
                },
                "component": {
                    "type": "application",
                    "name": report.target,
                    "description": "Public-facing banking endpoint"
                }
            },
            "components": [],
            "dependencies": []
        }

        # 2. Map Cryptographic Assets (TLS Data)
        if report.tls_data:
            crypto_component = {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-tls-{report.target}",
                "name": "TLS Configuration",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": report.tls_data.highest_tls_version,
                        "cipherSuites": [{"name": cipher} for cipher in report.tls_data.accepted_ciphers]
                    }
                },
                "properties": [
                    {"name": "pqc:status", "value": "Quantum Safe" if report.tls_data.is_pqc_ready else "Vulnerable"},
                    {"name": "pqc:key_exchange", "value": report.tls_data.key_exchange}
                ]
            }
            cbom["components"].append(crypto_component)

            # 3. Map the Certificate Details (CERT-In Annexure A)
            if report.tls_data.certificate:
                cert = report.tls_data.certificate
                cert_component = {
                    "type": "cryptographic-asset",
                    "bom-ref": f"cert-{cert.subject_cn}",
                    "name": cert.subject_cn,
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {
                            "subjectName": cert.subject_cn,
                            "issuerName": cert.issuer,
                            "notValidBefore": cert.valid_from,
                            "notValidAfter": cert.valid_to,
                            "signatureAlgorithmRef": cert.signature_algorithm,
                            "subjectPublicKeyRef": f"{cert.public_key_algorithm}-{cert.key_size}"
                        }
                    }
                }
                cbom["components"].append(cert_component)
                
                # Link the certificate to the TLS protocol
                cbom["dependencies"].append({
                    "ref": crypto_component["bom-ref"],
                    "dependsOn": [cert_component["bom-ref"]]
                })

        # 4. Return as formatted JSON string
        return json.dumps(cbom, indent=4)