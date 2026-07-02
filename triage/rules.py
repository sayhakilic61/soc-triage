# SOC Alarm Triyaj Konsolu — © 2026 Sayha Kılıç. Tüm hakları saklıdır.
# İzinsiz kopyalanamaz, değiştirilemez veya dağıtılamaz. Ayrıntı: LICENSE.
"""
SOC triyaj motoru — açıklanabilir öncelik skorlaması.

triage(alert, asset_tier, ti_hit, recent_count) saf bir fonksiyondur; Redis G/Ç'si
dışarıda (engine) yapılır. Skor 0-100, öncelik bantları:
  ≥80 P1 (Kritik) · ≥55 P2 (Yüksek) · ≥30 P3 (Orta) · <30 P4 (Düşük)
"""
from dataclasses import dataclass, field
from typing import List, Dict

from .mitre import technique_severity, technique_label, tactic_label
from .alerts import ASSET_TIER_LABEL

P1, P2, P3, P4 = "P1", "P2", "P3", "P4"
PRIORITY_LABEL = {P1: "Kritik", P2: "Yüksek", P3: "Orta", P4: "Düşük"}

SEVERITY_WEIGHT = {1: 8, 2: 18, 3: 45, 4: 65}
ASSET_WEIGHT = {"crown": 25, "server": 12, "workstation": 4}
TI_WEIGHT = 18
SUCCESS_WEIGHT = 15
CORRELATION_WEIGHT = 15
CORRELATION_MIN = 3


@dataclass
class Assessment:
    score: int
    priority: str
    factors: List[Dict] = field(default_factory=list)
    technique: str = ""
    techniqueLabel: str = ""
    tactic: str = ""


def _add(factors, code, label, points):
    factors.append({"code": code, "label": label, "points": points})


def triage(alert, asset_tier, ti_hit=False, recent_count=1) -> Assessment:
    factors = []
    base = 0

    # 1) Sensör önem derecesi
    sw = SEVERITY_WEIGHT.get(int(alert.severity), 18)
    _add(factors, "severity", f"Sensör önem derecesi ({alert.severity}/4)", sw)
    base += sw

    # 2) Varlık kritikliği
    aw = ASSET_WEIGHT.get(asset_tier, 4)
    _add(factors, "asset", f"Varlık: {ASSET_TIER_LABEL.get(asset_tier, asset_tier)} ({alert.host})", aw)
    base += aw

    # 3) MITRE teknik ciddiyeti
    mw = round(technique_severity(alert.technique) * 0.25)
    _add(factors, "mitre", f"Teknik: {technique_label(alert.technique)}", mw)
    base += mw

    # 4) Tehdit istihbaratı (IOC) eşleşmesi
    if ti_hit:
        _add(factors, "ti", "Tehdit istihbaratı: bilinen zararlı IP", TI_WEIGHT)
        base += TI_WEIGHT

    # 5) Başarılı saldırı
    if alert.outcome == "success":
        _add(factors, "success", "Saldırı başarılı (erişim sağlandı)", SUCCESS_WEIGHT)
        base += SUCCESS_WEIGHT

    # 6) Korelasyon — aynı kaynaktan çok alarm (olay oluşuyor)
    if recent_count >= CORRELATION_MIN:
        _add(factors, "correlation", f"Korelasyon: {recent_count} ilişkili alarm (olay)", CORRELATION_WEIGHT)
        base += CORRELATION_WEIGHT

    # 7) Güven ölçekleyici
    scaler = 0.6 + 0.4 * (int(alert.confidence) / 100.0)
    score = min(round(base * scaler), 100)

    if score >= 80:
        pr = P1
    elif score >= 55:
        pr = P2
    elif score >= 30:
        pr = P3
    else:
        pr = P4

    return Assessment(
        score=score, priority=pr, factors=factors,
        technique=alert.technique, techniqueLabel=technique_label(alert.technique),
        tactic=tactic_label(alert.technique),
    )
