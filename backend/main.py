import os

from fastapi import FastAPI, Depends, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import List
from datetime import datetime

from database import get_db, ThreatRecord
from detection import ThreatDetector

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

app = FastAPI(title="BrowserSIEM", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = ThreatDetector()
ws_clients: List[WebSocket] = []

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ── Schemas ───────────────────────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    url: str
    domain: str
    signals: dict = {}


# ── WebSocket broadcast ───────────────────────────────────────────────────────

async def broadcast(data: dict) -> None:
    dead = []
    for ws in ws_clients:
        try:
            await ws.send_json(data)
        except Exception:
            dead.append(ws)
    for ws in dead:
        ws_clients.remove(ws)


# ── Routes ────────────────────────────────────────────────────────────────────

@app.post("/analyze")
async def analyze(req: AnalyzeRequest, db: Session = Depends(get_db)):
    result = detector.analyze(req.url, req.domain, req.signals)

    if not result.detected:
        return {"threat_detected": False}

    record = ThreatRecord(
        url=req.url,
        domain=req.domain,
        attack_type=result.attack_type,
        severity=result.severity,
        risk_score=result.risk_score,
        confidence=result.confidence,
        reason=result.reason,
        indicators=result.indicators,
        blocked=result.blocked,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    payload = {
        "id": record.id,
        "url": record.url,
        "domain": record.domain,
        "attack_type": record.attack_type,
        "severity": record.severity,
        "risk_score": record.risk_score,
        "confidence": record.confidence,
        "reason": record.reason,
        "indicators": record.indicators,
        "blocked": record.blocked,
        "timestamp": record.timestamp.isoformat(),
    }
    await broadcast({"type": "threat", **payload})

    return {"threat_detected": True, **payload}


@app.get("/threats")
def get_threats(limit: int = 100, db: Session = Depends(get_db)):
    rows = (
        db.query(ThreatRecord)
        .order_by(ThreatRecord.timestamp.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id, "url": r.url, "domain": r.domain,
            "attack_type": r.attack_type, "severity": r.severity,
            "risk_score": r.risk_score, "confidence": r.confidence,
            "reason": r.reason, "indicators": r.indicators,
            "blocked": r.blocked, "timestamp": r.timestamp.isoformat(),
        }
        for r in rows
    ]


@app.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    threats = db.query(ThreatRecord).all()
    by_type: dict = {}
    for t in threats:
        by_type[t.attack_type] = by_type.get(t.attack_type, 0) + 1

    return {
        "total_threats": len(threats),
        "blocked": sum(1 for t in threats if t.blocked),
        "severity": {
            "CRITICAL": sum(1 for t in threats if t.severity == "CRITICAL"),
            "HIGH": sum(1 for t in threats if t.severity == "HIGH"),
            "MEDIUM": sum(1 for t in threats if t.severity == "MEDIUM"),
            "LOW": sum(1 for t in threats if t.severity == "LOW"),
        },
        "by_type": by_type,
    }


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    ws_clients.append(ws)
    try:
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_text("pong")
    except WebSocketDisconnect:
        if ws in ws_clients:
            ws_clients.remove(ws)


@app.get("/")
def dashboard():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.utcnow().isoformat()}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
