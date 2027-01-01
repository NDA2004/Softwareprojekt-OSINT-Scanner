from dataclasses import dataclass
from typing import List, Tuple

@dataclass
class Finding:
    role: str          
    category: str      
    value: str         
    base_weight: float 
    confidence: float = 1.0  

#Matrix zur bestimmung der Risiken verbesserungen folgen
SYNERGY_MATRIX = {
    ("Standort", "Täglicher Ablauf"): 1.8,      
    ("Standort", "Identität"): 1.6,     
    ("Identität", "Geburtstag"): 1.5,         
    ("Identität", "Firmenname"): 1.4,         
    ("Nutzername", "Geburtstag"): 1.2,
    ("Nutzername", "Freizeitaktivität"): 0.6,
}

DEFAULT_SYNERGY = 0.4  # Fallback, wenn Anker + Enrichment kombiniert werden, aber kein Spezialfall greift

def evaluate_findings(findings: List[Finding]) -> Tuple[int, str, List[dict]]:
    anchors = [f for f in findings if f.role == "ANCHOR"]
    enrichments = [f for f in findings if f.role == "ENRICHMENT"]


    if not anchors:
        return 0, "Alles in Ordnung hier besteht keine akute Gefahr", []


    dominant_anchor = max(anchors, key=lambda a: a.base_weight * a.confidence)
    base_score = dominant_anchor.base_weight * dominant_anchor.confidence
    
    breakdown = [{
        "Schwachstelle / Fund": f"[ANKER] {dominant_anchor.category}: {dominant_anchor.value}",
        "Vektor-Bewertung": f"Basis: {base_score:.1f} (Konfidenz {int(dominant_anchor.confidence*100)}%)",
        "Schweregrad": "Hoch" if base_score >= 7.0 else "Mittel"
    }]

  
    synergy_bonus = 0.0
    for item in enrichments:
        multiplier = SYNERGY_MATRIX.get(
            (dominant_anchor.category, item.category), 
            DEFAULT_SYNERGY
        )
        added_risk = item.base_weight * item.confidence * multiplier
        synergy_bonus += added_risk
        
        breakdown.append({
            "Schwachstelle / Fund": f"[weitere Hinweise] {item.category}: {item.value}",
            "Vektor-Bewertung": f"+{added_risk:.1f} (Synergie-Faktor {multiplier}x)",
            "Schweregrad": "Synergie-Verstärker"
        })

    # Die Bewertung der Risikobewertung
    final_score = min(100, int(round((base_score + synergy_bonus) * 10)))

    if final_score >= 75:
        level = " Sehr hoch Achtung"
    elif final_score >= 45:
        level = " Hoch hier musst du aufpassen"
    elif final_score >= 20:
        level = " Mittlerer Bereich eventuell nachsehen"
    else:
        level = " Keine wirkliche Bedrohung"

    return final_score, level, breakdown
