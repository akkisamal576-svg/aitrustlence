import sys
import json
sys.path.insert(0, '.')

from app import app

# Test the full API endpoint
with app.test_client() as client:
    # Test case 1: PayPal scam
    test_data = {'text': 'Click here to verify your paypal account at paypal-secure.xyz to claim your prize'}
    response = client.post('/api/detect', 
        data=json.dumps(test_data),
        content_type='application/json')
    
    result = json.loads(response.data)
    print("Test 1: PayPal scam text")
    print("=" * 60)
    print(f"Input: {test_data['text']}")
    print(f"is_scam: {result.get('is_scam')}")
    print(f"confidence: {result.get('confidence')}")
    print(f"real_url: {result.get('real_url')}")
    print(f"explanation: {result.get('explanation')}")
    print()
    
    # Test case 2: Simple URL only
    test_data2 = {'text': 'http://paypal-secure.xyz'}
    response2 = client.post('/api/detect', 
        data=json.dumps(test_data2),
        content_type='application/json')
    
    result2 = json.loads(response2.data)
    print("Test 2: URL only")
    print("=" * 60)
    print(f"Input: {test_data2['text']}")
    print(f"is_scam: {result2.get('is_scam')}")
    print(f"confidence: {result2.get('confidence')}")
    print(f"real_url: {result2.get('real_url')}")
    print(f"explanation: {result2.get('explanation')}")
    print()
    
    # Test case 3: With "paypal" keyword
    test_data3 = {'text': 'paypal security alert click here now'}
    response3 = client.post('/api/detect', 
        data=json.dumps(test_data3),
        content_type='application/json')
    
    result3 = json.loads(response3.data)
    print("Test 3: paypal keyword")
    print("=" * 60)
    print(f"Input: {test_data3['text']}")
    print(f"is_scam: {result3.get('is_scam')}")
    print(f"confidence: {result3.get('confidence')}")
    print(f"real_url: {result3.get('real_url')}")
    print(f"explanation: {result3.get('explanation')}")
