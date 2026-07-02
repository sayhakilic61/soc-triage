# SOC Alarm Triyaj Konsolu — © 2026 Sayha Kılıç. Tüm hakları saklıdır.
# İzinsiz kopyalanamaz, değiştirilemez veya dağıtılamaz. Ayrıntı: LICENSE.
"""
Güvenlik alarmı (Alert) modeli, varlık envanteri, tehdit istihbaratı (IOC)
ve senaryolar. Tamamen sentetik veri — gerçek kişi/sistem yoktur.
"""
from dataclasses import dataclass, asdict, field

# --- Varlık envanteri: host → kritiklik katmanı ---
# tier: "crown" (kritik), "server", "workstation"
ASSETS = {
    "srv-core-db-01":   "crown",       # ödeme veritabanı
    "srv-switch-01":    "crown",       # ödeme switch
    "srv-app-02":       "server",
    "srv-web-03":       "server",
    "ws-finance-11":    "workstation",
    "ws-hr-27":         "workstation",
    "ws-dev-42":        "workstation",
}
ASSET_TIER_LABEL = {"crown": "Kritik Varlık", "server": "Sunucu", "workstation": "İş İstasyonu"}

# --- Tehdit istihbaratı: bilinen zararlı IP'ler (sentetik) ---
THREAT_INTEL_IPS = {"203.0.113.66", "198.51.100.23", "185.220.101.7"}

SOURCES = {
    "IDS": "Saldırı Tespit (IDS)",
    "FW": "Güvenlik Duvarı",
    "AUTH": "Kimlik Doğrulama",
    "EDR": "Uç Nokta (EDR)",
    "DNS": "DNS",
}


@dataclass
class Alert:
    id: str
    ts: float
    source: str            # IDS/FW/AUTH/EDR/DNS
    signature: str         # sensör imzası (insan okuyabilir)
    severity: int          # sensör ham önem derecesi 1-4
    technique: str         # MITRE teknik id
    host: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    user: str = ""
    confidence: int = 70   # 0-100 sensör güveni
    outcome: str = ""      # "success" / "fail" / ""
    count: int = 1         # toplu alarm adedi (ör. 40 başarısız giriş)

    def to_dict(self):
        return {k: (str(v) if not isinstance(v, str) else v) for k, v in asdict(self).items()}

    @classmethod
    def from_dict(cls, d):
        return cls(
            id=d["id"], ts=float(d["ts"]), source=d["source"], signature=d["signature"],
            severity=int(d["severity"]), technique=d["technique"], host=d.get("host", ""),
            src_ip=d.get("src_ip", ""), dst_ip=d.get("dst_ip", ""), user=d.get("user", ""),
            confidence=int(d.get("confidence", 70)), outcome=d.get("outcome", ""),
            count=int(d.get("count", 1)),
        )


def asset_tier(host):
    return ASSETS.get(host, "workstation")


def is_known_bad(ip):
    return ip in THREAT_INTEL_IPS


# --------------------------------------------------------------------------
# Senaryolar — deterministik triyaj sonucu.
# kind: "single" tek alarm, "burst" ilişkili seri (korelasyon/olay).
# --------------------------------------------------------------------------
SCENARIOS = [
    {"key": "bruteforce_success", "name": "Kaba Kuvvet → Başarılı Giriş", "kind": "single",
     "source": "AUTH", "signature": "Çok sayıda başarısız SSH ardından başarılı giriş",
     "severity": 3, "technique": "T1110", "host": "srv-core-db-01",
     "src_ip": "203.0.113.66", "user": "root", "confidence": 90, "outcome": "success", "count": 42},

    {"key": "exfiltration", "name": "Veri Sızıntısı (Exfiltration)", "kind": "single",
     "source": "FW", "signature": "Bilinen C2 adresine büyük hacimli giden trafik",
     "severity": 4, "technique": "T1041", "host": "srv-app-02",
     "src_ip": "10.20.0.12", "dst_ip": "198.51.100.23", "confidence": 88},

    {"key": "c2_beacon", "name": "Bilinen Zararlı IP Teması (C2)", "kind": "single",
     "source": "DNS", "signature": "Host, tehdit listesindeki C2 alan adına yöneldi",
     "severity": 3, "technique": "T1071", "host": "ws-finance-11",
     "src_ip": "10.20.3.11", "dst_ip": "185.220.101.7", "confidence": 82},

    {"key": "powershell", "name": "Şüpheli PowerShell (LOLBin)", "kind": "single",
     "source": "EDR", "signature": "Kodlanmış (encoded) PowerShell komutu çalıştırıldı",
     "severity": 3, "technique": "T1059.001", "host": "ws-dev-42",
     "user": "dev42", "confidence": 76},

    {"key": "lateral", "name": "Yatay Hareket (SMB)", "kind": "burst",
     "source": "EDR", "signature": "Admin paylaşımı üzerinden çok sayıda hosta erişim",
     "severity": 3, "technique": "T1021.002", "hosts": ["srv-app-02", "srv-web-03", "srv-core-db-01"],
     "src_ip": "10.20.3.11", "user": "svc-backup", "confidence": 80},

    {"key": "portscan", "name": "Port Tarama", "kind": "single",
     "source": "IDS", "signature": "Dış IP'den geniş port taraması",
     "severity": 2, "technique": "T1046", "host": "srv-web-03",
     "src_ip": "203.0.113.66", "confidence": 70},

    {"key": "bruteforce_low", "name": "Kaba Kuvvet (düşük)", "kind": "single",
     "source": "AUTH", "signature": "Birkaç başarısız giriş denemesi",
     "severity": 1, "technique": "T1110", "host": "ws-hr-27",
     "src_ip": "10.20.4.27", "user": "guest", "confidence": 55, "outcome": "fail", "count": 5},

    {"key": "ransomware", "name": "Fidye Yazılımı Şüphesi", "kind": "single",
     "source": "EDR", "signature": "Kısa sürede toplu dosya şifreleme davranışı",
     "severity": 4, "technique": "T1486", "host": "srv-core-db-01",
     "confidence": 92},
]


def scenario_by_key(key):
    for s in SCENARIOS:
        if s["key"] == key:
            return s
    return None
