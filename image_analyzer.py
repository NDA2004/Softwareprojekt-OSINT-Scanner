from PIL import Image
from PIL.ExifTags import TAGS

def extract_exif(image_file):
    """Liest EXIF-Metadaten und GPS-Informationen speichereffizient aus."""
    results = {"has_exif": False, "has_gps": False, "details": []}
    
    try:
        # OPTIMIERUNG 1: 'with' sorgt dafür, dass die Datei danach zwingend aus 
        # dem RAM gelöscht/geschlossen wird. Verhindert Abstürze bei 1000+ Bildern.
        with Image.open(image_file) as image:
            
            # Sicherheitscheck: Manche Dateiformate (z.B. einfache PNGs) haben gar keine EXIF-Funktion
            if not hasattr(image, '_getexif'):
                return results
                
            exif_data = image._getexif()
            
            if not exif_data:
                return results
                
            results["has_exif"] = True
            
            for tag_id, value in exif_data.items():
                tag_name = TAGS.get(tag_id, tag_id)
                
                if tag_name == "Make":
                    results["details"].append(f"Kamera-Hersteller: {value}")
                elif tag_name == "Model":
                    results["details"].append(f"Kamera-Modell: {value}")
                elif tag_name == "DateTime":
                    results["details"].append(f"Aufnahmedatum: {value}")
                elif tag_name == "GPSInfo":
                    # OPTIMIERUNG 2: Prüfen, ob das GPS-Feld nicht nur existiert, sondern auch Daten enthält!
                    if value: 
                        results["has_gps"] = True
                        results["details"].append("Kritisch: Exakte GPS-Koordinaten gefunden!")
                        
    except Exception as e:
        results["details"].append(f"Fehler beim Auslesen (Dateiformat evtl. beschädigt): {e}")
        
    return results
