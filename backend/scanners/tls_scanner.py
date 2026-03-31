import logging
from datetime import datetime, UTC
from typing import Optional

from sslyze import (
    Scanner,
    ServerScanRequest,
    ServerNetworkLocation,
    ScanCommand,
)

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448

from core.models import TLSResult, CertificateData

logger = logging.getLogger("QuantumShield.TLS")

# The specific Post-Quantum algorithms we are hunting for (FIPS 203/204/205)
PQC_IDENTIFIERS = ["kyber", "ml-kem", "dilithium", "ml-dsa", "slh-dsa", "sphincs"]

def _extract_key_size(public_key) -> int:
    """Safely extracts key size from various cryptography public key types."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        return public_key.curve.key_size
    elif isinstance(public_key, dsa.DSAPublicKey):
        return public_key.key_size
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        return 256
    elif isinstance(public_key, ed448.Ed448PublicKey):
        return 448
    return 0

def run_tls_scan(target: str, port: int = 443) -> TLSResult:
    """
    Synchronous sslyze wrapper. 
    Performs full TLS handshake, cipher enumeration, and X.509 dissection.
    """
    result_data = TLSResult(
        highest_tls_version="Unknown",
        key_exchange="Unknown",
        cert_expiry_days=0
    )

    try:
        network_location = ServerNetworkLocation(hostname=target, port=port)
        scan_request = ServerScanRequest(
            server_location=network_location,
            scan_commands={
                ScanCommand.CERTIFICATE_INFO,
                ScanCommand.TLS_1_2_CIPHER_SUITES,
                ScanCommand.TLS_1_3_CIPHER_SUITES,
            }
        )
    except Exception as e:
        logger.error(f"Failed to setup TLS scan for {target}: {e}")
        return result_data

    # Initialize the scanner and queue the request
    scanner = Scanner()
    scanner.queue_scans([scan_request])
    
    for server_scan_result in scanner.get_results():
        if server_scan_result.scan_status == server_scan_result.scan_status.ERROR_NO_CONNECTIVITY:
            logger.error(f"TLS Scanner could not connect to {target}:{port}")
            return result_data

        # sslyze v6.x uses the .scan_result object
        scan_result = server_scan_result.scan_result

        # 1. Parse Certificate Info
        cert_attempt = scan_result.certificate_info
        if cert_attempt and cert_attempt.result and cert_attempt.result.certificate_deployments:
            cert = cert_attempt.result.certificate_deployments[0].received_certificate_chain[0]
            
            cn = "Unknown"
            for attribute in cert.subject:
                if attribute.oid == x509.oid.NameOID.COMMON_NAME:
                    cn = attribute.value
                    break
            
            issuer = cert.issuer.rfc4514_string()
            
            not_after = cert.not_valid_after_utc
            not_before = cert.not_valid_before_utc
            now = datetime.now(UTC)
            expiry_days = (not_after - now).days
            result_data.cert_expiry_days = expiry_days

            pub_key = cert.public_key()
            sig_algo = cert.signature_algorithm_oid._name
            
            if any(pqc in sig_algo.lower() for pqc in PQC_IDENTIFIERS):
                result_data.is_pqc_ready = True

            result_data.certificate = CertificateData(
                subject_cn=cn,
                issuer=issuer,
                valid_from=not_before.isoformat(),
                valid_to=not_after.isoformat(),
                expiry_days=expiry_days,
                signature_algorithm=sig_algo,
                public_key_algorithm=pub_key.__class__.__name__,
                key_size=_extract_key_size(pub_key),
                is_expired=expiry_days < 0
            )

        # 2. Enumerate Ciphers & Detect Hybrid PQC Key Exchange
        highest_version = "None"
        for command_attempt, version_str in [
            (scan_result.tls_1_2_cipher_suites, "TLS 1.2"),
            (scan_result.tls_1_3_cipher_suites, "TLS 1.3")
        ]:
            if command_attempt and command_attempt.result and command_attempt.result.accepted_cipher_suites:
                highest_version = version_str
                for cipher in command_attempt.result.accepted_cipher_suites:
                    cipher_name = cipher.cipher_suite.name
                    result_data.accepted_ciphers.append(cipher_name)
                    
                    if any(pqc in cipher_name.lower() for pqc in PQC_IDENTIFIERS):
                        result_data.is_pqc_ready = True
                        result_data.key_exchange = "Hybrid Post-Quantum"

        result_data.highest_tls_version = highest_version
        
        if result_data.key_exchange == "Unknown" and result_data.accepted_ciphers:
            if "TLS 1.3" in highest_version:
                result_data.key_exchange = "ECDHE / X25519 (TLS 1.3 Native)"
            else:
                result_data.key_exchange = "RSA / DHE / ECDHE (Classical)"

    return result_data