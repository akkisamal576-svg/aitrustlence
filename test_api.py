import requests
import json

# Test the text detection API
url = "http://127.0.0.1:5000/api/detect"

# Test 1: Scam text
scam_text = {
    "text": "Congratulations! You won a lottery. Click here to claim your prize immediately."
}

print("=" * 60)
print("TEST 1: Scam Text Detection")
print("=" * 60)
response = requests.post(url, json=scam_text)
data = response.json()

print(f"is_scam: {data.get('is_scam')}")
print(f"confidence: {data.get('confidence')}")
print(f"explanation: {data.get('explanation')}")
print()
print("English Explanation:")
print(f"  Title: {data['explanations']['en']['title']}")
print(f"  Reason Title: {data['explanations']['en']['reason_title']}")
for i, reason in enumerate(data['explanations']['en']['reasons'], 1):
    print(f"  Reason {i}: {reason[:100]}...")
print(f"  Advice: {data['explanations']['en']['advice'][:100]}...")
print()
print("Hindi Explanation:")
print(f"  Title: {data['explanations']['hi']['title']}")
print(f"  Reason Title: {data['explanations']['hi']['reason_title']}")
for i, reason in enumerate(data['explanations']['hi']['reasons'], 1):
    print(f"  Reason {i}: {reason[:100]}...")
print(f"  Advice: {data['explanations']['hi']['advice'][:100]}...")
print()

# Test 2: Safe text
safe_text = {
    "text": "Hello, I wanted to follow up on our meeting scheduled for tomorrow at 2pm."
}

print("=" * 60)
print("TEST 2: Safe Text Detection")
print("=" * 60)
response = requests.post(url, json=safe_text)
data = response.json()

print(f"is_scam: {data.get('is_scam')}")
print(f"confidence: {data.get('confidence')}")
print(f"explanation: {data.get('explanation')}")
print()
print("English Explanation:")
print(f"  Title: {data['explanations']['en']['title']}")
print(f"  Reason Title: {data['explanations']['en']['reason_title']}")
for i, reason in enumerate(data['explanations']['en']['reasons'], 1):
    print(f"  Reason {i}: {reason}")
print(f"  Advice: {data['explanations']['en']['advice']}")
print()
print("Hindi Explanation:")
print(f"  Title: {data['explanations']['hi']['title']}")
print(f"  Reason Title: {data['explanations']['hi']['reason_title']}")
for i, reason in enumerate(data['explanations']['hi']['reasons'], 1):
    print(f"  Reason {i}: {reason}")
print(f"  Advice: {data['explanations']['hi']['advice']}")
print()

print("=" * 60)
print("API TESTS COMPLETED SUCCESSFULLY!")
print("=" * 60)
