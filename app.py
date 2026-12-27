import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import CSRFProtect, FlaskForm
from wtforms import StringField, SubmitField, TextAreaField
from wtforms.validators import Length, Optional, Regexp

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
    sender_email = StringField(
        "Sender email address",
        validators=[
            Optional(),
            Length(max=254),
            Regexp(
                r"^(?:[^@<>\s]+@[^@<>\s]+\.[^@<>\s]+|<[^@<>\s]+@[^@<>\s]+\.[^@<>\s]+>)$",
                message="Enter a valid sender email address.",
            ),
        ],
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
    sender = form.sender_email.data or None

    if mode == "paste":
        content = (form.email_text.data or "").strip()
        if not content:
            raise ValueError("Paste an email before starting analysis.")
        return analyze_email(content, provided_sender=sender), "Pasted email"

    if mode == "eml":
        uploaded = request.files.get("email_file")
        if not uploaded or not uploaded.filename:
            raise ValueError("Choose an .eml file to upload.")

        if Path(uploaded.filename).suffix.lower() != ".eml":
            raise ValueError("Only .eml email files are supported.")

        raw_email = uploaded.read()
        if not raw_email:
            raise ValueError("The selected .eml file is empty.")

        return analyze_email(raw_email, provided_sender=sender), "Uploaded .eml file"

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
        result = analyze_email(extracted_text, provided_sender=sender)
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

    if request.method == "POST":
        if form.validate_on_submit():
            mode = request.form.get("input_mode", "paste")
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
