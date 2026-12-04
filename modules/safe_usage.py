import io 
from PIL import Image, ImageDraw, ImageOps

def safe_usage(image_file, redaction_boxes=None):
    Image_file.seek(0)
    with Image.open(image_file) as Img:
        Img = ImageOps.exif_transpose(Img)
        if Img.mode not in ("RBG", "RGBA"):
            Img = Img.convert("RGB")
        
        clean_Image = Image.new (Img.mode ,Img.size)
        clean_Image.putdata(list(img.getdata()))

        if redaction_boxes:
            draw = ImageDraw.Draw (clean_Image)
            for box in redaction_boxes:
                left, top, widht, height = box
                draw.rectangle (
                    [left, top, left + widht, top + height],
                    fill = "black"
                )
    output_format = "PNG" if clean_Image.mode == "RGBA" else "JPEG"

    memory_buffer = io.BytesIO()
    clean_Image.save(memory_buffer, format=output_format, quality=95)
    memory_buffer.seek(0)

    return memory_buffer.getvalue()
    

