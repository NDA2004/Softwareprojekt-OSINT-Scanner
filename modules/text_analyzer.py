import re
from modules.risk_engine import Finding

# OPTIMIERUNG 1: re.compile() lagert die Muster-Übersetzung aus.  F0CB-5AEF
# Das wird nur 1x beim Start geladen und macht das Programm bei 1000+ Texten bis zu 10x schneller.
PATTERNS = {
    "E-Mail-Adresse": re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
    "Telefonnummer": re.compile(r'(\+49|0)[1-9][0-9\s/-]{8,11}')
    # re.IGNORECASE direkt im Muster verankern
}

Geburtstag = re.compile(r'\b(0?[1-9]|[12][0-9]|3[01])\.(0?[1-9]|1[0-2])\.(19\d{2}|20\d{2})\b')
Erkennung_eines_Geburtsjahrs = re.compile(r'(?:geboren|geb\.|geburtstag|jahrgang)[^\d]{0,12}((?:19|20)\d{2})', re.IGNORECASE)

def find_birthday(text: str) -> list[Finding]:
    results = []
    for match in Geburtsdatum.finditer(text):
        year = int(match.group(3))
        if 1900 <= year <= 2012:
            results.append(
                Finding(role="ENRICHMENT", category="Geburtstag", value = match.group(0), base_weight = 3.0)
            )
    for match in Erkennung_eines_Geburtsjahrs.finditer(text):
        year_str=match.group(1)
        if not any (year_str in f.value for f in results ):
            results.append(
                Finding(role="ENRICHMENT", category="Geburtstag", value = match.group(0), base_weight = 3.0)
            )
    return results

def analyze_text_pii(text):
    """Sucht extrem performant nach sensiblen Daten in großen Textmengen."""
    findings = []
    
    if not text:
        return findings
    
    findings.extend(find_birthday(text))
    
    for category, pattern in PATTERNS.items():
        # OPTIMIERUNG 2: .finditer() ist ressourcenschonender als .findall() bei riesigen Textblöcken
        matches = list(pattern.finditer(text))
        
        if matches:
            findings.append({
                "kategorie": category,
                "anzahl": len(matches)
            })
            
    return findings