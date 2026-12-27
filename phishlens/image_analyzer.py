"""Local OCR helpers for screenshot-based email investigation."""

from io import BytesIO

from PIL import Image, ImageOps, UnidentifiedImageError
import pytesseract


MAX_IMAGE_PIXELS = 20_000_000
OCR_TIMEOUT_SECONDS = 15


def extract_text_from_image(image_bytes):
    """Extract visible text from an uploaded image without saving it."""
    if not image_bytes:
        raise ValueError("The screenshot is empty.")

    try:
        with Image.open(BytesIO(image_bytes)) as source:
            if source.width * source.height > MAX_IMAGE_PIXELS:
                raise ValueError(
                    "The screenshot dimensions are too large. "
                    "Use an image smaller than 20 megapixels."
                )
            source.verify()

        with Image.open(BytesIO(image_bytes)) as source:
            image = ImageOps.exif_transpose(source).convert("RGB")

        text = pytesseract.image_to_string(
            image,
            timeout=OCR_TIMEOUT_SECONDS,
        )
    except pytesseract.TesseractNotFoundError as exc:
        raise RuntimeError(
            "Tesseract OCR is not installed or could not be found."
        ) from exc
    except RuntimeError as exc:
        raise RuntimeError(
            "Screenshot text extraction timed out. Try a smaller or clearer image."
        ) from exc
    except (UnidentifiedImageError, OSError) as exc:
        raise ValueError(
            "The uploaded file is not a supported or readable image."
        ) from exc

    if not text.strip():
        raise ValueError(
            "No readable text was found. Try a clearer screenshot."
        )

    return text
