# PhishLens 🔍

**Multi-Format Phishing & PII Investigation Toolkit**

PhishLens is an open-source cybersecurity project designed to
investigate suspicious URLs, emails, images, QR codes, documents,
and potential personally identifiable information (PII) exposure.

## Current Features

- URL analysis
- Suspicious keyword detection
- IP address detection
- URL shortener detection
- Unicode domain detection
- Weighted risk scoring
- Automated tests

## Planned Features

- Email phishing analysis
- Image OCR analysis
- QR code analysis
- PDF and file inspection
- SHA-256 file hashing
- PII exposure detection
- Investigation reports
- Web-based dashboard

## Technology Stack

- Python
- Flask (planned)
- OpenCV
- Pillow
- PyMuPDF
- Pytest

## Installation

```bash
git clone YOUR_REPOSITORY_URL
cd PhishLens

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

## Current Status

Under active development. This is an educational
cybersecurity project, not a production security product.

## Safety

PhishLens is designed for authorized security investigations.
It does not automatically visit suspicious URLs or execute files.

## License

MIT License
