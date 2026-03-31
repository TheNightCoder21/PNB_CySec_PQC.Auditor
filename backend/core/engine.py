import asyncio
import logging
import time
from typing import Optional
from datetime import UTC, datetime

from rich.console import Console
from rich.logging import RichHandler

from core.models import PortResult, TLSResult, APIResult, ScanReport
from core.utils import RateLimiter
from scanners.api_scanner import run_api_scan
from scanners.port_scanner import run_port_scan
from scanners.recon_scanner import run_subdomain_discovery
from scanners.tls_scanner import run_tls_scan

console = Console()
logging.basicConfig(
    level="INFO",
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(console=console, rich_tracebacks=True)]
)
logger = logging.getLogger("QuantumShield")

class QuantumShieldEngine:
    def __init__(self, target: str, depth: str = "fast"):
        self.target = target
        self.depth = depth.lower()
        self.rate_limiter = asyncio.Semaphore(10)
        
    async def _execute_tls_scan(self) -> Optional[TLSResult]:
        logger.info(f"[cyan]Dispatching {self.depth.upper()} TLS Scanner for {self.target}...[/cyan]")
        try:
            return await asyncio.to_thread(run_tls_scan, self.target, self.depth)
        except Exception as e:
            logger.error(f"TLS scan failed for {self.target}: {e}")
            return None

    async def _execute_api_scan(self) -> Optional[APIResult]:
        logger.info(f"[cyan]Dispatching {self.depth.upper()} API Scanner for {self.target}...[/cyan]")
        return await run_api_scan(self.target, self.depth)

    async def _execute_port_scan(self) -> list[PortResult]:
        logger.info(f"[cyan]Dispatching {self.depth.upper()} Port Scanner for {self.target}...[/cyan]")
        try:
            return await asyncio.to_thread(run_port_scan, self.target, self.depth)
        except Exception as e:
            logger.error(f"Port scan failed for {self.target}: {e}")
            return []
        
    async def run_full_scan(self) -> ScanReport:
        start_time = time.perf_counter()
        logger.info(f"[bold green]Initializing QuantumShield Scan -> {self.target}[/bold green]")
        
        async with self.rate_limiter:
            recon_task = asyncio.create_task(run_subdomain_discovery(self.target))
            port_task = asyncio.create_task(self._execute_port_scan())
            tls_task = asyncio.create_task(self._execute_tls_scan())
            api_task = asyncio.create_task(self._execute_api_scan())

            try:
                results = await asyncio.wait_for(
                    asyncio.gather(recon_task, port_task, tls_task, api_task, return_exceptions=True),
                    timeout=55.0
                )
            except asyncio.TimeoutError:
                logger.error(f"[bold red]CRITICAL: Scan for {self.target} exceeded 55s timeout![/bold red]")
                raise

        recon_res, port_res, tls_res, api_res = results
        
        if isinstance(tls_res, Exception): tls_res = None
        if isinstance(api_res, Exception): api_res = None

        end_time = time.perf_counter()
        
        report = ScanReport(
            target=self.target,
            scan_timestamp=datetime.now(UTC),
            discovered_subdomains=recon_res if not isinstance(recon_res, Exception) else [],
            ports=port_res if not isinstance(port_res, Exception) else [],
            tls_data=tls_res,
            api_data=api_res,
            execution_time_sec=round(end_time - start_time, 2)
        )
        
        logger.info(f"[bold green]Scan complete for {self.target} in {report.execution_time_sec}s[/bold green]")
        return report

if __name__ == "__main__":
    try:
        import uvloop # type: ignore
        uvloop.install()
    except ImportError:
        pass
    
    async def main():
        engine = QuantumShieldEngine("api.pnbbank.com", "fast")
        final_report = await engine.run_full_scan()
        console.print_json(final_report.model_dump_json())

    asyncio.run(main())