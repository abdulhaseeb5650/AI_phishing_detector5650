import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, request
from analyzer import analyze_message, extract_urls
from url_checker import check_virustotal_url

app = Flask(__name__)


@app.post("/api/analyze")
def analyze():
    data = request.get_json(silent=True) or {}
    message = (data.get("message") or "").strip()[:12000]
    if not message:
        return jsonify(error="Paste a message first."), 400
    result = analyze_message(message)
    urls = extract_urls(message)
    vt = [{"url": u, **check_virustotal_url(u)} for u in urls[:3]]
    return jsonify(result=result, urls=urls, virustotal=vt)


@app.get("/api/health")
def health():
    return jsonify(
        gemini=bool(os.getenv("GEMINI_API_KEY")),
        virustotal=bool(os.getenv("VIRUSTOTAL_API_KEY")),
    )
