import base64
import os
import requests

VT_URL = "https://www.virustotal.com/api/v3/urls"

def _get_api_key():
    key = os.getenv("VIRUSTOTAL_API_KEY")
    try:
        import streamlit as st
        key = key or st.secrets.get("VIRUSTOTAL_API_KEY", "")
    except Exception:
        pass
    return key

def check_virustotal_url(url):
    """
    Look up an existing VirusTotal URL report only.
    This intentionally does not submit unknown URLs, because submitted indicators
    become part of VirusTotal's dataset and may be visible to its community.
    """
    api_key = _get_api_key()
    if not api_key:
        return {"status": "not_configured"}

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        response = requests.get(
            f"{VT_URL}/{url_id}",
            headers={"x-apikey": api_key, "accept": "application/json"},
            timeout=12,
        )
        if response.status_code == 404:
            return {"status": "not_found"}
        if response.status_code == 429:
            return {"status": "error", "message": "Rate limit reached. Try again later."}
        response.raise_for_status()
        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        return {"status": "found", "stats": stats, "reputation": attributes.get("reputation", 0)}
    except requests.RequestException as exc:
        return {"status": "error", "message": str(exc)}
    except (ValueError, TypeError, KeyError):
        return {"status": "error", "message": "Unexpected response from VirusTotal."}
