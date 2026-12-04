import streamlit as st
import pandas as pd
import html
from modules.image_analyzer import extract_exif
from modules.text_analyzer import analyze_text_pii
from modules.risk_engine import evaluate_findings, findings
from modules.safe_usage import safe_usage

st.set_page_config(page_title="OSINT Privacy Scanner", layout="wide")
st.title("OSINT Privacy & Reconnaissance Scanner")
st.markdown("Analysiert öffentlich zugängliche Bilder und Texte auf versteckte PII.")

col1, col2 = st.columns(2)

with col1:
    st.subheader("1. Bild-Analyse (Massenscan)")
    uploaded_files = st.file_uploader(
        "Zieh einen ganzen Ordner oder mehrere Fotos hier rein", 
        type=["jpg", "jpeg", "png"], 
        accept_multiple_files=True
    )
    
    exif_results = {"has_exif": False, "has_gps": False, "details": []}
    
    if uploaded_files:
        st.info(f" Analysiere {len(uploaded_files)} Datei(en)...")
        
        gps_findings = []
        exif_findings = []
        
        for file in uploaded_files:
            try:
                res = extract_exif(file)
                if res["has_gps"]:
                    exif_results["has_gps"] = True
                    gps_findings.append({
                        "Name (Fundtyp)": " GPS-Koordinaten",
                        "Gescannte Datei": file.name,
                        "Details": ", ".join(res["details"])
                    })
                elif res["has_exif"]:
                    exif_results["has_exif"] = True
                    exif_findings.append({
                        "Name (Fundtyp)": " Kamera-Metadaten",
                        "Gescannte Datei": file.name,
                        "Details": ", ".join(res["details"])
                    })
            except Exception as e:
                st.caption(f" Datei '{file.name}' konnte nicht gelesen werden (Beschädigung/Format).")

        # SZENARIO A: KRITISCH (GPS gefunden)
        if gps_findings:
            st.error(f" KRITISCH: GPS-Geodaten in {len(gps_findings)} Datei(en) gefunden!")
            all_findings = gps_findings + exif_findings
            st.dataframe(pd.DataFrame(all_findings), use_container_width=True, hide_index=True)
            
        # SZENARIO B & C: HOCH / MITTEL (Nur EXIF-Metadaten)
        elif exif_findings:
            st.warning(f"UNKRITISCH: Metadaten in {len(exif_findings)} Datei(en) gefunden.")
            st.dataframe(pd.DataFrame(exif_findings), use_container_width=True, hide_index=True)
            
        # SZENARIO D: SICHER (Keine Metadaten)
        else:
            st.success(" SICHER: Alle Bilder sind frei von GPS- und EXIF-Metadaten.")


with col2:
    st.subheader("2. Text-Analyse (Social Media Profil)")
    raw_text = st.text_area(
        "Post oder Bio-Text eingeben:",
        height=150,
        placeholder="Hallo! Ich bin Max, am 12.10.1995 geboren..."
    )
    
    text_findings = []
    if raw_text:
        MAX_LENGTH = 5000
        if len(raw_text) > MAX_LENGTH:
            st.error(f"Eingabe zu lang! Erlaubt sind max. {MAX_LENGTH} Zeichen.")
        else:
            safe_text = html.escape(raw_text)
            text_findings = analyze_text_pii(safe_text)
            
            # SZENARIOS A, B, C: Funde im Text
            if text_findings:
                st.warning(f" {len(text_findings)} sensible Datenkategorien im Text erkannt!")
                with st.expander("Genaue Text-Treffer anzeigen"):
                    for finding in text_findings:
                        st.markdown(f"**{finding['kategorie']}** ({finding['anzahl']}x)")
                        if "treffer" in finding:
                            st.write(f"↳ Auslöser: `{', '.join(finding['treffer'])}`")
            # SZENARIO D: Text eingegeben, aber komplett sauber
            else:
                st.success("SICHER: Keine PII-Muster oder Anomalien im Text erkannt.")

st.divider()

# ==========================================
# GESAMT-RISIKOBEWERTUNG (DYNAMISCHES BANNER)
# ==========================================
if uploaded_files or raw_text:
    st.subheader("Digital Footprint Risk Score")
    
    score, level, breakdown = calculate_risk_score(exif_results, text_findings)
    
    m1, m2 = st.columns(2)
    m1.metric("Risiko Score (0-100)", f"{score} Punkte")
    m2.metric("Bedrohungsstufe", level)
    
    st.progress(score / 100)
    
    # Dynamisches Feedback-Banner passend zur Stufe
    if "KRITISCH" in level:
        st.error(" KRITISCHE BEDROHUNG: Die Daten enthalten direkte Angriffsvektoren (z. B. Live-Standort oder Identitäts-Anker).")
    elif "HOCH" in level:
        st.warning(" HOHE BEDROHUNG: Mehrere sensible Datenpunkte vergrößern die Angriffsfläche deutlich.")
    elif "MITTEL" in level or "GERING" in level:
        st.info(" MÄSSIGES RISIKO: Einzelne Informationen exponiert. Geringe direkte Missbrauchsgefahr.")
    else:
        st.success(" SICHER: Es wurden keine verwertbaren Spuren gefunden.")
    
    if breakdown:
        st.write("### Detailauswertung (Threat Breakdown):")
        df_breakdown = pd.DataFrame(breakdown, columns=["Schwachstelle / Fund", "Vektor-Bewertung", "Schweregrad"])
        st.dataframe(df_breakdown, use_container_width=True, hide_index=True)