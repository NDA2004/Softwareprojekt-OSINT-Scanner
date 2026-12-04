import io 
from PIL import Image, ImageDraw, ImageOps

def safe_usage(Image_file, redaction_boxes=None):
    Image_file.seek(0)
    with Image.open(Image_file) as Img:
        Img = ImageOps.exif_transpose(Img)
        if Img.mode not in ("RGB", "RGBA"):
            Img = Img.convert("RGB")
        
        clean_Image = Image.new (Img.mode ,Img.size)
        clean_Image.putdata(list(Img.getdata()))

        if redaction_boxes:
            draw = ImageDraw.Draw (clean_Image)
            for box in redaction_boxes:
                left, top, width, height = box
                draw.rectangle (
                    [left, top, left + width, top + height],
                    fill = "black"
                )
    output_format = "PNG" if clean_Image.mode == "RGBA" else "JPEG"

    memory_buffer = io.BytesIO()
    clean_Image.save(memory_buffer, format=output_format, quality=95)


    return memory_buffer.getvalue()
    

