"""
OpSecGuard API - WebSocket Stream Scan Route

WebSocket /v1/scan/stream endpoint for real-time log piping.
Clients send JSON messages with log lines and receive scan results
per message in real-time — ideal for tailing live logs.
"""

import json
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.models import LeakInfo
from app.scanner.engine import scan_line

logger = logging.getLogger("opsecguard.stream")

router = APIRouter(prefix="/v1/scan", tags=["streaming"])


@router.websocket("/stream")
async def scan_stream_endpoint(websocket: WebSocket):
    """
    WebSocket streaming scan endpoint.

    Protocol:
        Client sends JSON messages with one of two formats:
            1. Single line:  {"log": "some log line"}
            2. Batch:        {"logs": ["line1", "line2", ...]}

        Server responds with JSON for each line scanned:
            {
                "line_index": 0,
                "leak_detected": true,
                "leaks": [{"type": "...", "line_index": 0}],
                "sanitized_line": "..."
            }

    Connection Lifecycle:
        - Client connects → server accepts
        - Client sends log lines as JSON → server responds per line
        - Client disconnects → server logs and cleans up
    """
    await websocket.accept()
    line_counter = 0

    try:
        while True:
            # Receive raw text from WebSocket
            raw_message = await websocket.receive_text()

            try:
                data = json.loads(raw_message)
            except json.JSONDecodeError:
                await websocket.send_json({
                    "error": "Invalid JSON. Send {\"log\": \"...\"} or {\"logs\": [\"...\"]}"
                })
                continue

            # Extract log lines from the message
            lines: list[str] = []
            if "log" in data:
                lines = [str(data["log"])]
            elif "logs" in data:
                lines = [str(l) for l in data["logs"]]
            else:
                await websocket.send_json({
                    "error": "Message must contain 'log' (string) or 'logs' (array)."
                })
                continue

            # Scan each line synchronously and send results immediately
            for line in lines:
                leaks, sanitized = scan_line(line, line_counter)

                result = {
                    "line_index": line_counter,
                    "leak_detected": len(leaks) > 0,
                    "leaks": [
                        {"type": leak.type, "line_index": leak.line_index}
                        for leak in leaks
                    ],
                    "sanitized_line": sanitized,
                }

                await websocket.send_json(result)
                line_counter += 1

    except WebSocketDisconnect:
        logger.info(
            "WebSocket client disconnected after %d lines processed.",
            line_counter,
        )
    except Exception as e:
        logger.error("WebSocket error: %s", str(e))
        try:
            await websocket.close(code=1011, reason="Internal server error")
        except Exception:
            pass
