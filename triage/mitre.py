# SOC Alarm Triyaj Konsolu — © 2026 Sayha Kılıç. Tüm hakları saklıdır.
# İzinsiz kopyalanamaz, değiştirilemez veya dağıtılamaz. Ayrıntı: LICENSE.
"""
MITRE ATT&CK teknik kataloğu (alt küme) — triyaj için.
Her teknik: (ad, taktik, temel ciddiyet 0-100).
"""

TACTICS = {
    "TA0001": "İlk Erişim",
    "TA0002": "Yürütme",
    "TA0003": "Kalıcılık",
    "TA0004": "Yetki Yükseltme",
    "TA0005": "Savunma Atlatma",
    "TA0006": "Kimlik Bilgisi Erişimi",
    "TA0007": "Keşif",
    "TA0008": "Yatay Hareket",
    "TA0009": "Toplama",
    "TA0011": "Komuta-Kontrol (C2)",
    "TA0010": "Sızdırma (Exfiltration)",
    "TA0040": "Etki",
}

# teknik: (ad, taktik_id, temel_ciddiyet)
TECHNIQUES = {
    "T1110":     ("Kaba Kuvvet (Brute Force)",           "TA0006", 45),
    "T1110.001": ("Parola Tahmini",                      "TA0006", 45),
    "T1046":     ("Ağ Servisi Keşfi (Port Tarama)",      "TA0007", 30),
    "T1059":     ("Komut ve Betik Yorumlayıcı",          "TA0002", 55),
    "T1059.001": ("PowerShell",                          "TA0002", 60),
    "T1078":     ("Geçerli Hesaplar",                    "TA0003", 55),
    "T1021":     ("Uzak Servisler",                      "TA0008", 60),
    "T1021.002": ("SMB / Admin Paylaşımı",               "TA0008", 62),
    "T1071":     ("Uygulama Katmanı Protokolü (C2)",     "TA0011", 65),
    "T1041":     ("C2 Kanalıyla Sızdırma",               "TA0010", 75),
    "T1486":     ("Fidye Yazılımı (Şifreleme)",          "TA0040", 90),
    "T1567":     ("Web Servisine Sızdırma",              "TA0010", 70),
}


def technique(tid):
    return TECHNIQUES.get(tid, ("Bilinmeyen Teknik", "TA0005", 40))


def technique_label(tid):
    name, _, _ = technique(tid)
    return f"{tid} · {name}"


def tactic_label(tid):
    name, tactic_id, _ = technique(tid)
    return TACTICS.get(tactic_id, "Bilinmeyen")


def technique_severity(tid):
    return technique(tid)[2]
