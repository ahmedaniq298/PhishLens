import os
from io import BytesIO

os.environ.setdefault(
    "PHISHLENS_SECRET_KEY",
    "test-only-secret-key-not-for-real-use-123456",
)

import pytest
from PIL import Image

import app as app_module


@pytest.fixture
def client():
    app_module.app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        RATELIMIT_ENABLED=False,
    )
    with app_module.app.test_client() as test_client:
        yield test_client


def test_home_page_loads(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Paste Email" in response.data
    assert b"Upload .eml" in response.data
    assert b"Upload Screenshot" in response.data


def test_pasted_email_analysis(client):
    response = client.post("/", data={
        "input_mode": "paste",
        "email_text": (
            "From: sender@example.com\n"
            "To: user@example.net\n"
            "Subject: Hello\n\n"
            "A normal message."
        ),
    })
    assert response.status_code == 200
    assert b"Investigation results" in response.data
    assert b"Pasted email" in response.data


def test_empty_pasted_email_is_rejected(client):
    response = client.post("/", data={
        "input_mode": "paste",
        "email_text": "",
    })
    assert response.status_code == 200
    assert b"Paste an email before starting analysis." in response.data


def test_eml_upload_analysis(client):
    raw_email = (
        b"From: sender@example.com\r\n"
        b"To: user@example.net\r\n"
        b"Subject: Test message\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Hello from an uploaded email.\r\n"
    )
    response = client.post(
        "/",
        data={
            "input_mode": "eml",
            "email_file": (BytesIO(raw_email), "message.eml"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"Investigation results" in response.data
    assert b"Uploaded .eml file" in response.data


def test_eml_upload_rejects_wrong_extension(client):
    response = client.post(
        "/",
        data={
            "input_mode": "eml",
            "email_file": (BytesIO(b"not an email"), "message.txt"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"Only .eml email files are supported." in response.data


def test_screenshot_upload_uses_local_ocr(client, monkeypatch):
    monkeypatch.setattr(
        app_module,
        "extract_text_from_image",
        lambda image_bytes: (
            "From: sender@example.com\n"
            "To: user@example.net\n"
            "Subject: OCR test\n\n"
            "Text extracted from screenshot."
        ),
    )

    image_buffer = BytesIO()
    Image.new("RGB", (100, 60), "white").save(image_buffer, format="PNG")
    image_buffer.seek(0)

    response = client.post(
        "/",
        data={
            "input_mode": "screenshot",
            "screenshot_file": (image_buffer, "email.png"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"Screenshot (OCR)" in response.data
    assert b"Screenshot analysis uses OCR" in response.data


def test_screenshot_rejects_wrong_extension(client):
    response = client.post(
        "/",
        data={
            "input_mode": "screenshot",
            "screenshot_file": (BytesIO(b"not an image"), "email.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"Supported screenshot formats" in response.data


def test_ocr_failure_is_reported(client, monkeypatch):
    def fail_ocr(_):
        raise RuntimeError("Tesseract OCR is not installed.")

    monkeypatch.setattr(app_module, "extract_text_from_image", fail_ocr)

    image_buffer = BytesIO()
    Image.new("RGB", (20, 20), "white").save(image_buffer, format="PNG")
    image_buffer.seek(0)

    response = client.post(
        "/",
        data={
            "input_mode": "screenshot",
            "screenshot_file": (image_buffer, "email.png"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert b"Tesseract OCR is not installed." in response.data


def test_image_analyzer_rejects_empty_input():
    from phishlens.image_analyzer import extract_text_from_image

    with pytest.raises(ValueError, match="empty"):
        extract_text_from_image(b"")
