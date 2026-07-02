# SOC Alarm Triyaj Konsolu — © 2026 Sayha Kılıç. Tüm hakları saklıdır.
# İzinsiz kopyalanamaz, değiştirilemez veya dağıtılamaz. Ayrıntı: LICENSE.
"""
TRIYAJ MOTORU — gerçek zamanlı alarm önceliklendirme tüketicisi
================================================================
Redis Streams 'alerts.raw' akışını consumer group ile tüketir; her alarmı
varlık kritikliği, tehdit istihbaratı, MITRE teknik ciddiyeti ve korelasyon
ile skorlar, P1–P4 önceliği üretir, 'alerts.scored'a yazar ve UI olayını
yayınlar. Aynı kaynaktan gelen ilişkili alarmlar olaya (incident) bağlanır.
"""
import asyncio
import os
import json
import time

import redis.asyncio as redis

from triage.alerts import Alert, asset_tier, is_known_bad
from triage.rules import triage, PRIORITY_LABEL

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")
STREAM_IN = os.getenv("STREAM_IN", "alerts.raw")
STREAM_OUT = os.getenv("STREAM_OUT", "alerts.scored")
GROUP = os.getenv("ENGINE_GROUP", "triage")
CONSUMER = os.getenv("HOSTNAME", "engine-1")
UI_CHANNEL = "ui:events"
CORR_WINDOW = float(os.getenv("CORRELATION_WINDOW", "120"))

r = redis.from_url(REDIS_URL, decode_responses=True)


async def ensure_group():
    try:
        await r.xgroup_create(STREAM_IN, GROUP, id="0", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise


async def correlate(src_ip, ts):
    """Aynı kaynaktan pencere içindeki alarm sayısı (korelasyon)."""
    if not src_ip:
        return 1
    key = f"corr:{src_ip}"
    await r.zadd(key, {f"{ts}:{time.time_ns()}": ts})
    await r.zremrangebyscore(key, "-inf", ts - CORR_WINDOW)
    await r.expire(key, int(CORR_WINDOW) + 5)
    return int(await r.zcard(key))


async def bump_stats(pr):
    pipe = r.pipeline()
    pipe.hincrby("stats", "total", 1)
    pipe.hincrby("stats", pr, 1)
    await pipe.execute()


async def process(msg_id, data):
    a = Alert.from_dict(data)
    tier = asset_tier(a.host)
    ti_hit = is_known_bad(a.src_ip) or is_known_bad(a.dst_ip)
    recent = await correlate(a.src_ip, a.ts)
    res = triage(a, tier, ti_hit=ti_hit, recent_count=recent)

    incident = recent >= 3
    if incident and a.src_ip:
        await r.sadd("incidents", a.src_ip)

    await bump_stats(res.priority)
    scored = {**a.to_dict(), "score": str(res.score), "priority": res.priority,
              "technique": res.technique, "factors": json.dumps(res.factors, ensure_ascii=False)}
    await r.xadd(STREAM_OUT, scored, maxlen=1000, approximate=True)

    await r.publish(UI_CHANNEL, json.dumps({
        "type": "scored",
        "id": a.id, "ts": int(a.ts * 1000), "source": a.source, "signature": a.signature,
        "host": a.host, "srcIp": a.src_ip, "dstIp": a.dst_ip, "user": a.user,
        "severity": a.severity, "confidence": a.confidence, "count": a.count,
        "score": res.score, "priority": res.priority, "priorityLabel": PRIORITY_LABEL[res.priority],
        "technique": res.technique, "techniqueLabel": res.techniqueLabel, "tactic": res.tactic,
        "tier": tier, "tiHit": ti_hit, "correlated": recent, "incident": incident,
        "factors": res.factors,
    }, ensure_ascii=False))
    await r.xack(STREAM_IN, GROUP, msg_id)


async def main():
    await ensure_group()
    print(f"[engine] {CONSUMER} · {STREAM_IN} → {STREAM_OUT} dinleniyor")
    while True:
        try:
            resp = await r.xreadgroup(GROUP, CONSUMER, {STREAM_IN: ">"}, count=20, block=5000)
        except redis.ConnectionError:
            await asyncio.sleep(1); continue
        if not resp:
            continue
        for _s, msgs in resp:
            for mid, data in msgs:
                try:
                    await process(mid, data)
                except Exception as e:
                    print(f"[engine] hata {mid}: {e}")
                    await r.xack(STREAM_IN, GROUP, mid)


if __name__ == "__main__":
    asyncio.run(main())
