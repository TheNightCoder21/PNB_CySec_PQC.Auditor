import logging
import nmap
from typing import List
from core.models import PortResult

logger = logging.getLogger("QuantumShield.Port")

TARGET_PORTS = "80,443,636,1194,4500,8080,8443,9443"

def run_port_scan(target: str, depth: str = "fast") -> List[PortResult]:
    """Synchronous nmap wrapper with depth selection and VPN fingerprinting."""
    results = []
    
    try:
        nm = nmap.PortScanner()
    except nmap.PortScannerError:
        logger.error("CRITICAL: Nmap binary is not installed or not in PATH.")
        return results

    try:
        if depth == "deep":
            args = '-sS -sV -Pn -p- --min-rate 500 --max-retries 2'
            ports_to_scan = "" 
        else:
            args = '-sS -sV -Pn --min-rate 500 --max-retries 2'
            ports_to_scan = TARGET_PORTS

        nm.scan(target, ports_to_scan, arguments=args)
        
        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                lport = nm[host][proto].keys()
                for port in sorted(lport):
                    state = nm[host][proto][port]['state']
                    service = nm[host][proto][port]['name']
                    
                    if port == 1194:
                        service = "OpenVPN" if 'openvpn' in service.lower() else service
                    elif port == 4500:
                        service = "IPSec VPN" if 'ipsec' in service.lower() else service
                        
                    results.append(PortResult(port=port, state=state, service=service))
    except Exception as e:
        logger.error(f"Port scan failed on {target}: {e}")
        
    return results