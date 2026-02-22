import url_detector

# Test with some URLs
test_urls = [
    'http://sb1.com/login',
    'https://www.sbi.co.in',
    'http://fake-paypal-verify.com'
]

for url in test_urls:
    print(f'\n--- Testing: {url} ---')
    result = url_detector.detect_url(url)
    print(f'Result: {result["is_scam"]}')
    print(f'Confidence: {result["confidence"]}')
    print(f'Dataset check: {result["details"]["phishing_dataset_check"]}')
    print(f'Reasons: {result["explanations"]["en"]["reasons"][:2]}')
