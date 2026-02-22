import url_detector

test_urls = [
    'http://sb1.com/login',
    'http://paypa1-verify.com', 
    'http://fake-ldbi.com',
    'https://www.sbi.co.in',
    'http://arnazon.com',
    'http://hdfc-verify.com'
]

print("=" * 60)
print("Testing Homograph Attack Detection")
print("=" * 60)

for url in test_urls:
    print(f"\n--- Testing: {url} ---")
    result = url_detector.detect_url(url)
    print(f"Result: {result['is_scam']}")
    print(f"Confidence: {result['confidence']}")
    print(f"Reasons: {result['explanations']['en']['reasons']}")
    if result['real_url']:
        print(f"Real URL: {result['real_url']}")
