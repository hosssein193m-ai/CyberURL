"""QR code generation functions."""

from ..URL import URL


def url_to_qrcode(url: URL, filename: str = "qrcode.png", size: int = 300):
    """
    Generate QR code for a URL.
    
    Requires: pip install qrcode[pil]
    """
    try:
        import qrcode
        qr = qrcode.QRCode(
            version=1,
            box_size=10,
            border=4,
        )
        qr.add_data(str(url))
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        img.save(filename)
        return filename
    except ImportError:
        return "QR code generation requires qrcode library"


def url_to_qrcode_base64(url: URL, size: int = 300) -> str:
    """
    Generate QR code as base64 string.
    
    Requires: pip install qrcode[pil]
    """
    import io
    import base64
    try:
        import qrcode
        qr = qrcode.QRCode(version=1, box_size=10, border=4)
        qr.add_data(str(url))
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        
        buffered = io.BytesIO()
        img.save(buffered, format="PNG")
        return base64.b64encode(buffered.getvalue()).decode()
    except ImportError:
        return "QR code generation requires qrcode library"