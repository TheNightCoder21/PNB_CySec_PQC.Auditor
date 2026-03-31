import asyncio
import logging
import random
from typing import Dict, Any, List
import httpx

from core.models import APIResult

logger = logging.getLogger("QuantumShield.API")

API_PATHS = [
    "/", "/api", "/api/v1", "/graphql", "/swagger.json", 
    "/openapi.json", "/actuator", "/health", "/.well-known/openid-configuration"
]

SECURITY_HEADERS = [
    "Strict-Transport-Security", "X-Content-Type-Options",
    "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"
]

# WAF Evasion: Modern, legitimate browser strings
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "QuantumShield-Scanner/1.0 Security-Assessment" # Keeping one honest signature for compliance
]

async def probe_endpoint(client: httpx.AsyncClient, base_url: str, path: str) -> Dict[str, Any]:
    """Probes an endpoint with micro-jitter and rotated headers to evade WAF rate limits."""
    url = f"{base_url}{path}"
    
    # JITTER: Random delay between 50ms and 250ms before firing
    await asyncio.sleep(random.uniform(0.05, 0.25))
    
    # ROTATION: Pick a random User-Agent for this specific request
    headers = {"User-Agent": random.choice(USER_AGENTS)}
    
    try:
        response = await client.get(url, headers=headers, follow_redirects=True)
        return {
            "path": path,
            "status": response.status_code,
            "headers": response.headers,
            "text": response.text[:500].lower()
        }
    except httpx.RequestError:
        return {"path": path, "status": 0, "headers": {}, "text": ""}

async def run_api_scan(target: str) -> APIResult:
    """Executes API footprinting with WAF evasion tactics."""
    base_url = f"https://{target}"
    result = APIResult()
    
    # We no longer set a global User-Agent here. It's handled per-request in probe_endpoint.
    async with httpx.AsyncClient(verify=False, timeout=10.0, http2=True) as client:
        # Fire requests concurrently, but the jitter inside probe_endpoint will stagger them naturally
        tasks = [probe_endpoint(client, base_url, path) for path in API_PATHS]
        responses = await asyncio.gather(*tasks)
        
    # --- Data Analysis Phase ---
    root_response = next((r for r in responses if r["path"] == "/"), None)
    if root_response and root_response["status"] > 0:
        found_headers = {k.lower() for k in root_response["headers"].keys()}
        for sec_header in SECURITY_HEADERS:
            if sec_header.lower() not in found_headers:
                result.missing_headers.append(sec_header)

    for res in responses:
        status = res["status"]
        path = res["path"]
        text = res["text"]
        
        if status == 0:
            continue
            
        if path in ["/swagger.json", "/openapi.json"] and status == 200:
            result.has_public_docs = True
            
        if path in ["/actuator", "/health"] and status == 200:
            if "status" in text or "up" in text:
                result.has_exposed_actuators = True
                
        if status == 401 or status == 403: # Expanded to check auth headers on 403s as well
            auth_header = res["headers"].get("www-authenticate", "").lower()
            if "bearer" in auth_header:
                result.auth_type = "JWT/Bearer"
            elif "basic" in auth_header:
                result.auth_type = "HTTP Basic Auth (Weak)"
            elif "oauth" in auth_header:
                result.auth_type = "OAuth 2.0"
                
        if path == "/graphql" and (status == 200 or status == 400):
            result.api_type = "GraphQL"
        elif "application/json" in res["headers"].get("content-type", "").lower():
            if result.api_type == "Unknown":
                result.api_type = "REST/JSON"

    return result