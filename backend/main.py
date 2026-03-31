import uvicorn
import json
import logging
import time
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Dict, Any

from core.engine import QuantumShieldEngine
from core.cbom_generator import CBOMGenerator

# Enterprise Telemetry
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
    handlers=[logging.FileHandler("quantum_shield_audit.log"), logging.StreamHandler()]
)
logger = logging.getLogger("QuantumShield.API")

app = FastAPI(title="QuantumShield API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-Memory Cache to prevent DDoS during live demos
SCAN_CACHE: Dict[str, dict] = {}
CACHE_TTL_SECONDS = 300 

class ScanRequest(BaseModel):
    target: str
    depth: str = "fast"

@app.post("/api/scan/cbom")
async def generate_cbom(request: ScanRequest):
    """Executes a scan and returns a CycloneDX 1.5 CBOM with Caching."""
    cache_key = f"{request.target}_{request.depth}"
    
    if cache_key in SCAN_CACHE:
        cached_data = SCAN_CACHE[cache_key]
        if time.time() - cached_data["timestamp"] < CACHE_TTL_SECONDS:
            logger.info(f"Serving CACHED CBOM for {request.target} ({request.depth})")
            return JSONResponse(content=cached_data["payload"])
            
    logger.info(f"Initiating FRESH {request.depth.upper()} CBOM scan for {request.target}")
    
    try:
        # FIX: Added request.depth so the frontend dropdown actually works!
        engine = QuantumShieldEngine(request.target, request.depth)
        report = await engine.run_full_scan()
        
        cbom_json_string = CBOMGenerator.generate_json(report)
        payload = json.loads(cbom_json_string)
        
        SCAN_CACHE[cache_key] = {"timestamp": time.time(), "payload": payload}
        return JSONResponse(content=payload)
        
    except Exception as e:
        logger.error(f"API Scan Error on {request.target}: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8443, reload=True)