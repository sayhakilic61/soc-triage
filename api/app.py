# SOC Alarm Triyaj Konsolu — © 2026 Sayha Kılıç. Tüm hakları saklıdır.
# İzinsiz kopyalanamaz, değiştirilemez veya dağıtılamaz. Ayrıntı: LICENSE.
"""
API / ALARM ÜRETİCİ + Dashboard köprüsü
=======================================
- POST /api/simulate {scenario} : senaryonun alarm(lar)ını 'alerts.raw' akışına üretir.
- POST /api/reset               : istatistik + korelasyon + akışları sıfırlar.
- GET  /api/scenarios /api/stats /health
- WS   /ws                      : Redis 'ui:events' → tarayıcı (skorlanan alarmlar).

Tamamen sentetik alarm verisi; gerçek kişi/sistem yoktur.
"""
import asyncio
import os
import json
import time
import uuid

import redis.asyncio as redis
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from triage.alerts import Alert, SCENARIOS, scenario_by_key
from triage.mitre import technique_label, tactic_label

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")
STREAM_IN = os.getenv("STREAM_IN", "alerts.raw")
STREAM_OUT = os.getenv("STREAM_OUT", "alerts.scored")
UI_CHANNEL = "ui:events"

app = FastAPI(title="SOC Triyaj API")
r = redis.from_url(REDIS_URL, decode_responses=True)


def _id():
    return "al_" + uuid.uuid4().hex[:12]


def build_scenario(s):
    alerts = []
    common = dict(source=s["source"], signature=s["signature"], severity=s["severity"],
                  technique=s["technique"], src_ip=s.get("src_ip", ""), dst_ip=s.get("dst_ip", ""),
                  user=s.get("user", ""), confidence=s.get("confidence", 70),
                  outcome=s.get("outcome", ""), count=s.get("count", 1))
    if s["kind"] == "single":
        alerts.append(Alert(id=_id(), ts=time.time(), host=s["host"], **common))
    elif s["kind"] == "burst":
        now = time.time()
        for i, host in enumerate(s["hosts"]):
            alerts.append(Alert(id=_id(), ts=now + i, host=host, **common))
    return alerts


async def produce(alerts):
    for a in alerts:
        await r.xadd(STREAM_IN, a.to_dict(), maxlen=2000, approximate=True)
        await asyncio.sleep(0.2)


@app.get("/health")
async def health():
    try:
        await r.ping(); return {"ok": True}
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=503)


@app.get("/api/scenarios")
async def scenarios():
    return [{"key": s["key"], "name": s["name"], "technique": s["technique"],
             "techniqueLabel": technique_label(s["technique"]),
             "tactic": tactic_label(s["technique"])} for s in SCENARIOS]


@app.post("/api/simulate")
async def simulate(body: dict | None = None):
    key = (body or {}).get("scenario")
    s = scenario_by_key(key) if key else None
    if s is None:
        import random
        s = random.choice(SCENARIOS)
    alerts = build_scenario(s)
    asyncio.create_task(produce(alerts))
    return {"ok": True, "scenario": s["name"], "count": len(alerts)}


@app.post("/api/reset")
async def reset():
    async for k in r.scan_iter("corr:*"):
        await r.delete(k)
    await r.delete("stats", "incidents", STREAM_IN, STREAM_OUT)
    await r.publish(UI_CHANNEL, json.dumps({"type": "reset"}))
    return {"ok": True}


@app.get("/api/stats")
async def stats():
    h = await r.hgetall("stats")
    inc = await r.scard("incidents")
    return {
        "total": int(h.get("total", 0) or 0),
        "P1": int(h.get("P1", 0) or 0), "P2": int(h.get("P2", 0) or 0),
        "P3": int(h.get("P3", 0) or 0), "P4": int(h.get("P4", 0) or 0),
        "incidents": inc,
    }


@app.websocket("/ws")
async def ws(websocket: WebSocket):
    await websocket.accept()
    pubsub = r.pubsub()
    await pubsub.subscribe(UI_CHANNEL)
    try:
        async for m in pubsub.listen():
            if m.get("type") == "message":
                await websocket.send_text(m["data"])
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        await pubsub.unsubscribe(UI_CHANNEL)
        await pubsub.close()
