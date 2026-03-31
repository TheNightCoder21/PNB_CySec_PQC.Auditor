from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime

class PortResult(BaseModel):
    port: int
    state: str
    service: str

class CertificateData(BaseModel):
    subject_cn: str
    issuer: str
    valid_from: str
    valid_to: str
    expiry_days: int
    signature_algorithm: str
    public_key_algorithm: str
    key_size: int
    is_expired: bool

class TLSResult(BaseModel):
    highest_tls_version: str
    accepted_ciphers: List[str] = Field(default_factory=list)
    key_exchange: str
    is_pqc_ready: bool = False
    cert_expiry_days: int
    certificate: Optional[CertificateData] = None
    vulnerabilities: List[str] = Field(default_factory=list)

class APIResult(BaseModel):
    auth_type: str = "Unknown"
    api_type: str = "Unknown"
    missing_headers: list[str] = Field(default_factory=list)
    has_public_docs: bool = False
    has_exposed_actuators: bool = False

class ScanReport(BaseModel):
    target: str
    scan_timestamp: datetime
    discovered_subdomains: List[str] = Field(default_factory=list) # <--- ADD THIS LINE
    ports: list[PortResult] = Field(default_factory=list)
    tls_data: Optional[TLSResult] = None
    api_data: Optional[APIResult] = None
    execution_time_sec: float