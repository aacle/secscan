"""HTTP API for the web frontend: POST /api/scan -> the same JSON report the CLI emits.

Run:  uvicorn secscan.api:app --port 8000        (or: secscan-serve)
Dev:  the Vite dev server proxies /api to this app (see web/vite.config.ts).
Prod: if web/dist exists it is served at / by this app (single-server deploy).
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from . import __version__
from .scan import scan_target

app = FastAPI(title="secscan", version=__version__)
_origins = [o.strip() for o in os.environ.get(
    "SECSCAN_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware, allow_origins=_origins, allow_methods=["GET", "POST"], allow_headers=["*"],
)

# Scans are CPU/network heavy; cap concurrency instead of piling up threads.
_semaphore = asyncio.Semaphore(2)


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=300)
    fast: bool = False
    deep: bool = False
    active: bool = False
    attack_surface: bool = False
    timeout: float = Field(default=4.0, ge=1.0, le=15.0)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__}


@app.post("/api/scan/stream")
async def scan_stream(req: ScanRequest):
    """SSE stream: `data: {json}\\n\\n` events — start/stage/category_start/category_done/complete|error,
    with the final event carrying the full report dict."""
    await _acquire_or_429()
    queue: asyncio.Queue = asyncio.Queue()
    loop = asyncio.get_running_loop()

    def progress(event):
        loop.call_soon_threadsafe(queue.put_nowait, event)

    async def generate():
        async def worker():
            try:
                report = await asyncio.to_thread(
                    scan_target, req.target, timeout=req.timeout, fast=req.fast, ports=None,
                    attack_surface=req.attack_surface, deep=req.deep, active=req.active,
                    progress=progress,
                )
                progress({"type": "result", "report": report.to_dict()})
            except ValueError as exc:
                progress({"type": "error", "message": str(exc)})
            except Exception as exc:  # never leave the client hanging
                progress({"type": "error", "message": "Scan failed: %s" % exc})
            finally:
                progress({"type": "done"})

        task = asyncio.create_task(worker())
        try:
            while True:
                event = await queue.get()
                if event.get("type") == "done":
                    break
                yield "data: %s\n\n" % json.dumps(event)
        finally:
            task.cancel()
            _semaphore.release()

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _acquire_or_429():
    try:
        await asyncio.wait_for(_semaphore.acquire(), timeout=2.0)
        return True
    except asyncio.TimeoutError:
        raise HTTPException(status_code=429, detail="Scanner is busy — try again in a few seconds.")


@app.post("/api/scan")
async def scan(req: ScanRequest):
    acquired = False
    try:
        await asyncio.wait_for(_semaphore.acquire(), timeout=2.0)
        acquired = True
    except asyncio.TimeoutError:
        raise HTTPException(status_code=429, detail="Scanner is busy — try again in a few seconds.")
    try:
        report = await asyncio.to_thread(
            scan_target, req.target, timeout=req.timeout, fast=req.fast, ports=None,
            attack_surface=req.attack_surface, deep=req.deep, active=req.active,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        if acquired:
            _semaphore.release()
    return report.to_dict()


def _frontend_dist() -> Path:
    return Path(__file__).resolve().parents[2] / "web" / "dist"


_dist = _frontend_dist()
if _dist.is_dir():
    from fastapi.staticfiles import StaticFiles

    app.mount("/", StaticFiles(directory=str(_dist), html=True), name="frontend")


def main():
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
