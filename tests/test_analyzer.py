from analyzer import extract_urls, _heuristic_analysis

def test_extract_urls():
    urls = extract_urls("Visit https://example.com and www.test.com.")
    assert urls == ["https://example.com", "http://www.test.com"]

def test_heuristic_detects_urgent_credential_request():
    result = _heuristic_analysis(
        "URGENT: your account is suspended. Verify your password and OTP immediately."
    )
    assert result["risk_score"] > 20
    assert result["indicators"]
