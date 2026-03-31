import asyncio
from time import monotonic

class RateLimiter:
    """A zero-dependency, standard-library async rate limiter."""
    def __init__(self, calls: int, period: float):
        self.calls = calls
        self.period = period
        self.semaphore = asyncio.Semaphore(calls)
        self.timestamps = []

    async def __aenter__(self):
        await self.semaphore.acquire()
        now = monotonic()
        
        # Clean up timestamps older than our period
        self.timestamps = [t for t in self.timestamps if now - t < self.period]
        
        if len(self.timestamps) >= self.calls:
            sleep_time = self.period - (now - self.timestamps[0])
            if sleep_time > 0:
                await asyncio.sleep(sleep_time)
        
        self.timestamps.append(monotonic())
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        self.semaphore.release()