import os
import pymupdf
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import CSRFProtect, FlaskForm
from wtforms import SubmitField, TextAreaField
from wtforms.validators import Length, Optional

from phishlens.email_analyzer import analyze_email
from phishlens.image_analyzer import extract_text_from_image


load_dotenv(Path(__file__).with_name(".env"))

secret = os.environ.get("PHISHLENS_SECRET_KEY")
if not secret or len(secret) < 32:
    raise RuntimeError("A valid PHISHLENS_SECRET_KEY is required.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secret,
    WTF_CSRF_SECRET_KEY=secret,
    WTF_CSRF_TIME_LIMIT=3600,
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_NAME="phishlens_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

csrf = CSRFProtect(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["60 per hour"],
    storage_uri="memory://",
)


class EmailForm(FlaskForm):
    email_text = TextAreaField(
        "Email content",
        validators=[Optional(), Length(max=100000)],
    )
    submit = SubmitField("Analyze email")


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "base-uri 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "img-src 'self' data:; "
        "style-src 'self'; "
        "script-src 'self'; "
        "connect-src 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


def analyze_uploaded_input(mode, form):
    """Validate and analyze one selected input source."""
    if mode == "paste":
        content = (form.email_text.data or "").strip()
        if not content:
            raise ValueError("Paste an email before starting analysis.")
        return analyze_email(content), "Pasted email"

    if mode == "eml":
        uploaded = request.files.get("email_file")
        if not uploaded or not uploaded.filename:
            raise ValueError("Choose an .eml file to upload.")

        extension = Path(uploaded.filename).suffix.lower()
        if extension not in {".eml", ".pdf"}:
            raise ValueError("Only .eml and .pdf email files are supported.")

        file_bytes = uploaded.read()
        if not file_bytes:
            raise ValueError("The selected email file is empty.")

        if extension == ".eml":
            return analyze_email(file_bytes), "Uploaded .eml file"

        try:
            with pymupdf.open(stream=file_bytes, filetype="pdf") as document:
                if document.is_encrypted:
                    raise ValueError("Password-protected PDFs are not supported.")
                if document.page_count > 50:
                    raise ValueError("PDFs with more than 50 pages are not supported.")

                extracted_text = "\n".join(
                    page.get_text("text") for page in document
                ).strip()
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("The selected PDF is invalid or could not be read.") from exc

        if not extracted_text:
            raise ValueError(
                "No selectable text was found in this PDF. "
                "Try uploading an email screenshot instead."
            )

        result = analyze_email(extracted_text[:100000])
        result["limitations"].append(
            "PDF analysis uses extracted visible text. Original email headers, "
            "sender authentication (SPF/DKIM/DMARC), and hidden link destinations "
            "are not reliably preserved in a PDF."
        )
        result["limitations"].append(
            "PDF attachments and embedded files are not opened or analyzed."
        )
        return result, "Uploaded PDF (text extraction)"

    if mode == "screenshot":
        uploaded = request.files.get("screenshot_file")
        if not uploaded or not uploaded.filename:
            raise ValueError("Choose an email screenshot to upload.")

        allowed_extensions = {".png", ".jpg", ".jpeg", ".webp"}
        if Path(uploaded.filename).suffix.lower() not in allowed_extensions:
            raise ValueError(
                "Supported screenshot formats are PNG, JPG, JPEG and WEBP."
            )

        image_bytes = uploaded.read()
        extracted_text = extract_text_from_image(image_bytes)
        result = analyze_email(extracted_text)
        result["limitations"].append(
            "Screenshot analysis uses OCR. Original email headers, "
            "authentication results and hidden link destinations may not "
            "be available in the image."
        )
        return result, "Screenshot (OCR)"

    raise ValueError("Choose a valid email input method.")


@app.route("/", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def index():
    form = EmailForm()
    result = None
    error = None
    source_label = None
    active_mode = "paste"

    if request.method == "POST":
        submitted_mode = request.form.get("input_mode", "paste")
        active_mode = submitted_mode if submitted_mode in {"paste", "eml", "screenshot"} else "paste"
        if form.validate_on_submit():
            mode = active_mode
            try:
                result, source_label = analyze_uploaded_input(mode, form)
                app.logger.info(
                    "Email analysis completed; source=%s; risk score=%s",
                    source_label,
                    result["risk_score"],
                )
            except (ValueError, RuntimeError) as exc:
                error = str(exc)
            except Exception:
                app.logger.exception("Email analysis failed.")
                error = (
                    "The email could not be analyzed. "
                    "Check the input and try again."
                )
        else:
            error = "Check the submitted fields and try again."

    return render_template(
        "index.html",
        form=form,
        result=result,
        error=error,
        source_label=source_label,
        active_mode=active_mode,
    )


@app.errorhandler(413)
def too_large(error):
    return render_template(
        "error.html",
        code=413,
        message="The upload exceeds the 5 MB size limit.",
    ), 413


@app.errorhandler(429)
def rate_limited(error):
    return render_template(
        "error.html",
        code=429,
        message="Too many requests. Please wait before trying again.",
    ), 429


@app.errorhandler(400)
def bad_request(error):
    return render_template(
        "error.html",
        code=400,
        message="The request could not be validated. Reload the page and try again.",
    ), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
