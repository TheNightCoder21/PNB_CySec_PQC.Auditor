import dns.asyncresolver
import dns.resolver
import httpx
import logging
from typing import List

logger = logging.getLogger("QuantumShield.Recon")

async def run_subdomain_discovery(target: str) -> List[str]:
    """Queries Certificate Transparency logs for hidden attack surfaces."""
    # Extract the base domain (e.g., api.pnbbank.com -> pnbbank.com)
    parts = target.split('.')
    base_domain = ".".join(parts[-2:]) if len(parts) >= 2 else target
    
    # crt.sh is the global database of all SSL certificates ever issued
    url = f"https://crt.sh/?q=%25.{base_domain}&output=json"
    subdomains = set()
    
    logger.info(f"[cyan]Dispatching Attack Surface Recon for {base_domain}...[/cyan]")
    
    # We use a completely non-intrusive API call
    async with httpx.AsyncClient(timeout=15.0) as client:
        try:
            response = await client.get(url)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name = entry.get("name_value", "").lower()
                    # Clean up wildcards and multi-line entries
                    for sub in name.split('\n'):
                        if not sub.startswith('*') and sub != target:
                            subdomains.add(sub)
        except Exception as e:
            logger.error(f"Recon failed for {base_domain}: {e}")
    
    validated_domains = []
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 2.0

    logger.info(f"[cyan]Validating {len(subdomains)} subdomains for Takeover Vulnerabilities...[/cyan]")
    
    for sub in sorted(list(subdomains))[:15]:
        try:
            # Query the CNAME records
            answers = await resolver.resolve(sub, 'CNAME')
            for rdata in answers:
                cname_target = rdata.target.to_text().lower()
                # Check against common vulnerable cloud providers
                if any(provider in cname_target for provider in ["s3.amazonaws.com", "github.io", "azurewebsites.net"]):
                    logger.warning(f"[bold red]POTENTIAL TAKEOVER: {sub} points to {cname_target}[/bold red]")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
            pass # Domain doesn't have a CNAME or didn't resolve, which is fine
            
        validated_domains.append(sub)

    return validated_domains