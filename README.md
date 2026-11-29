# Secure Document Management System (CS3002)

Setup:
  python -m venv venv
  venv\Scripts\activate        (Linux/Mac: source venv/bin/activate)
  pip install -r requirements.txt

Run:
  flask --app app run

Open http://127.0.0.1:5000 . The first registered user becomes the administrator.
For HTTPS deployment set SDMSHTTPS=1 and run behind a TLS reverse proxy.

Tests (use a temporary data folder, not your real data):
  python tests/attackTests.py

Libraries: Flask, cryptography (pyca).