"""
URL Detection Module
Combines ML model with Google Safe Browsing API for comprehensive URL detection
Including HOMOGRAPH ATTACK DETECTION for character substitution attacks
Also connects to MongoDB phishing URL dataset
"""

import re
import requests
from urllib.parse import urlparse
import os

# Try to import whois
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

# Google Safe Browsing API Key
GOOGLE_SAFE_BROWSING_KEY = os.environ.get('GOOGLE_SAFE_BROWSING_KEY', '')

# =============================
# MONGODB PHISHING URL DATASET CONNECTION
# =============================

# MongoDB Configuration for Phishing URL Dataset
PHISHING_MONGO_URI = 'mongodb://127.0.0.1:27017/'
PHISHING_DB_NAME = 'malicious'
PHISHING_COLLECTION_NAME = 'URL'

# In-memory cache for phishing URLs
phishing_urls_cache = None
phishing_urls_loaded = False


def load_phishing_urls_from_mongodb():
    """Load phishing URLs from MongoDB dataset"""
    global phishing_urls_cache, phishing_urls_loaded
    
    if phishing_urls_loaded:
        return phishing_urls_cache
    
    try:
        from pymongo import MongoClient
        
        # Connect to MongoDB
        client = MongoClient(PHISHING_MONGO_URI, serverSelectionTimeoutMS=5000)
        client.server_info()  # Test connection
        
        # Access database and collection
        db = client[PHISHING_DB_NAME]
        collection = db[PHISHING_COLLECTION_NAME]
        
        # Get all URLs from collection
        urls = []
        for doc in collection.find({}, {'url': 1, 'type': 1, '_id': 0}):
            if 'url' in doc:
                urls.append(doc['url'])
        
        phishing_urls_cache = set(urls)
        phishing_urls_loaded = True
        
        print(f"[INFO] Loaded {len(phishing_urls_cache)} phishing URLs from MongoDB")
        return phishing_urls_cache
        
    except Exception as e:
        print(f"[ERROR] Failed to load phishing URLs from MongoDB: {e}")
        phishing_urls_cache = set()
        phishing_urls_loaded = True
        return phishing_urls_cache


def check_phishing_dataset(url):
    """Check if URL exists in phishing dataset"""
    global phishing_urls_cache
    
    # Load if not loaded
    if not phishing_urls_loaded:
        load_phishing_urls_from_mongodb()
    
    if phishing_urls_cache is None:
        return False
    
    # Normalize URL for comparison
    url_lower = url.lower()
    
    # Check exact match
    if url_lower in phishing_urls_cache:
        return True
    
    # Check without protocol
    url_no_proto = url_lower.replace('http://', '').replace('https://', '')
    if url_no_proto in phishing_urls_cache:
        return True
    
    # Check with www prefix
    if not url_no_proto.startswith('www.'):
        if 'www.' + url_no_proto in phishing_urls_cache:
            return True
    
    return False

# Popular brands with their common fake variations
BRAND_VARIATIONS = {
    'paypal': ['paypa1', 'paypai', 'paypaI', 'payp4l', 'paypall', 'paypai'],
    'amazon': ['arnazon', 'amaz0n', 'amazrn', 'amazom', 'amaz0n'],
    'google': ['g00gle', 'googl3', 'googie', 'g00gl3'],
    'facebook': ['faceb00k', 'facebok', 'faceboook', 'faceb00k'],
    'apple': ['app1e', 'appie', 'appl3'],
    'microsoft': ['micros0ft', 'microsft', 'm1crosoft', 'mircosoft'],
    'instagram': ['1nstagram', 'instagran', 'instagrarn'],
    'netflix': ['netf1ix', 'netf1ox', 'netfiix'],
    'whatsapp': ['whatsapp', 'whatsap', 'whats4pp'],
    'sbi': ['sb1', '5bi', 'sbii', '5b1', 'real-idbi', 'fake-ldbi', 'real-idbi', 'ldbi'],
    'hdfc': ['hdf5', 'hdfic', 'h0fc', 'hdfic'],
    'icici': ['ic1ci', '1c1c1', 'ic1c1', 'icis1', 'lcici'],
    'axis': ['ax1s', 'ax15', 'axls'],
    'kotak': ['k0tak', 'k0tak'],
    'pnb': ['pn6', 'pni'],
    'uidai': ['u1dai', 'u1da1'],
    'income tax': ['1ncome tax', '1ncometax'],
    'gst': ['g5t'],
    'paytm': ['payt1', 'payt7', 'p4ytm'],
    'phonepe': ['phonep3', 'phon3pe'],
}

# Suspicious TLDs
SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.link', '.gq', '.tk', '.ml', '.cf', '.ga', '.work', '.live', '.shop']

# Digit to letter substitutions
DIGIT_TO_LETTER = {'1': 'l/i', '0': 'o', '3': 'e', '5': 's', '4': 'a', '7': 't', '8': 'b'}


def detect_homograph_attack(url):
    """Detect homograph attacks - character substitutions"""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        if domain.startswith('www.'):
            domain = domain[4:]
        
        findings = []
        risk_score = 0
        
        # Check brand variations
        for brand, variations in BRAND_VARIATIONS.items():
            for variation in variations:
                if variation in domain:
                    findings.append(f"'{variation}' looks like '{brand}' - character substitution!")
                    risk_score += 45
        
        # Check digit substitutions
        domain_clean = domain.replace('.', '').replace('-', '')
        for digit, letters in DIGIT_TO_LETTER.items():
            if digit in domain_clean:
                findings.append(f"Digit '{digit}' may be substituting {letters}")
                risk_score += 20
        
        # Check suspicious TLD + brand
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                for brand in BRAND_VARIATIONS.keys():
                    if brand in domain.replace('-', '').replace('.', ''):
                        findings.append(f"Brand '{brand}' with suspicious TLD '{tld}'")
                        risk_score += 35
                        break
        
        # Check @ symbol
        if '@' in url:
            findings.append("URL contains @ symbol - credential harvesting!")
            risk_score += 50
        
        # Check IP address
        if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
            findings.append("URL uses IP address instead of domain")
            risk_score += 30
        
        return {'is_homograph': len(findings) > 0, 'risk_score': min(risk_score, 100), 'findings': findings}
    except Exception as e:
        return {'is_homograph': False, 'risk_score': 0, 'findings': [], 'error': str(e)}


def suggest_real_url(suspicious_url):
    """Suggest legitimate URL based on suspicious domain"""
    try:
        domain = suspicious_url.lower()
        for prefix in ['www.', 'http://', 'https://']:
            domain = domain.replace(prefix, '')
        
        domain_name = domain.split('.')[0] if '.' in domain else domain
        
        # Check variations
        for brand, variations in BRAND_VARIATIONS.items():
            for variation in variations:
                if domain_name == variation or variation in domain_name:
                    legit = LEGITIMATE_URLS.get(brand)
                    if legit:
                        return {'brand': brand, 'real_url': legit['url']}
        
        # Try removing digits
        cleaned = ''.join(c for c in domain_name if not c.isdigit())
        for brand in LEGITIMATE_URLS.keys():
            if cleaned in brand.replace(' ', '') or brand.replace(' ', '') in cleaned:
                return {'brand': brand, 'real_url': LEGITIMATE_URLS[brand]['url']}
        
        return None
    except:
        return None


# =============================
# LEGITIMATE URL DATABASE
# =============================

LEGITIMATE_URLS = {
    'sbi': {'name': 'State Bank of India', 'url': 'https://www.sbi.co.in'},
    'hdfc': {'name': 'HDFC Bank', 'url': 'https://www.hdfcbank.com'},
    'icici': {'name': 'ICICI Bank', 'url': 'https://www.icicibank.com'},
    'axis': {'name': 'Axis Bank', 'url': 'https://www.axisbank.com'},
    'kotak': {'name': 'Kotak Mahindra Bank', 'url': 'https://www.kotak.com'},
    'pnb': {'name': 'Punjab National Bank', 'url': 'https://www.pnbindia.in'},
    'paytm': {'name': 'Paytm', 'url': 'https://paytm.com'},
    'phonepe': {'name': 'PhonePe', 'url': 'https://www.phonepe.com'},
    'paypal': {'name': 'PayPal', 'url': 'https://www.paypal.com'},
    'amazon': {'name': 'Amazon', 'url': 'https://www.amazon.com'},
    'flipkart': {'name': 'Flipkart', 'url': 'https://www.flipkart.com'},
    'google': {'name': 'Google', 'url': 'https://www.google.com'},
    'microsoft': {'name': 'Microsoft', 'url': 'https://www.microsoft.com'},
    'apple': {'name': 'Apple', 'url': 'https://www.apple.com'},
    'netflix': {'name': 'Netflix', 'url': 'https://www.netflix.com'},
    'facebook': {'name': 'Facebook', 'url': 'https://www.facebook.com'},
    'instagram': {'name': 'Instagram', 'url': 'https://www.instagram.com'},
    'twitter': {'name': 'X (Twitter)', 'url': 'https://twitter.com'},
    'linkedin': {'name': 'LinkedIn', 'url': 'https://www.linkedin.com'},
    'uidai': {'name': 'UIDAI Aadhaar', 'url': 'https://uidai.gov.in'},
    'income tax': {'name': 'Income Tax India', 'url': 'https://www.incometax.gov.in'},
    'gst': {'name': 'GST Portal', 'url': 'https://www.gst.gov.in'},
}


def extract_url_features(url):
    """Extract features from URL"""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path
        
        features = {
            'url_length': len(url),
            'domain_length': len(domain),
            'num_dots': url.count('.'),
            'num_hyphens': url.count('-'),
            'num_digits': sum(c.isdigit() for c in url),
            'num_special': sum(not c.isalnum() for c in url),
            'has_https': 1 if parsed.scheme == 'https' else 0,
            'has_www': 1 if domain.startswith('www.') else 0,
            'has_ip': 1 if re.match(r'\d+\.\d+\.\d+\.\d+', domain) else 0,
            'has_suspicious_tld': 1 if any(url.lower().endswith(tld) for tld in ['.xyz', '.top', '.click', '.link', '.gq', '.tk']) else 0,
            'has_login': 1 if 'login' in url.lower() else 0,
            'has_verify': 1 if 'verify' in url.lower() else 0,
            'has_secure': 1 if 'secure' in url.lower() else 0,
            'has_account': 1 if 'account' in url.lower() else 0,
            'has_update': 1 if 'update' in url.lower() else 0,
            'has_bank': 1 if 'bank' in url.lower() else 0,
            'has_paypal': 1 if 'paypal' in url.lower() else 0,
            'has_amazon': 1 if 'amazon' in url.lower() else 0,
        }
        return features
    except Exception as e:
        return {'error': str(e)}


SCORING_WEIGHTS = {
    'has_ip': 30, 'has_suspicious_tld': 25, 'has_login': 15, 'has_verify': 15,
    'has_secure': 10, 'has_account': 10, 'has_update': 10, 'has_bank': 15,
    'has_paypal': 15, 'has_amazon': 15, 'has_https': -10, 'has_www': -5,
    'url_length': 0.05, 'num_digits': 0.5,
}


def calculate_ml_score(url):
    """Calculate phishing score"""
    features = extract_url_features(url)
    if 'error' in features:
        return {'score': 50, 'confidence': 0.5}
    
    score = 0
    reasons = []
    
    for feature, weight in SCORING_WEIGHTS.items():
        if feature in features:
            value = features[feature]
            if isinstance(weight, (int, float)) and isinstance(value, (int, float)):
                score += weight * value
                if weight > 10 and value > 0:
                    reasons.append(f"Found: {feature}")
            elif isinstance(value, int) and value > 0:
                score += weight
                reasons.append(f"Found: {feature}")
    
    score = max(0, min(100, score))
    confidence = min(0.95, 0.5 + len(features) / 100)
    
    return {'score': score, 'confidence': confidence, 'reasons': reasons[:8]}


def check_google_safe_browsing(url):
    """Check URL using Google Safe Browsing API"""
    if not GOOGLE_SAFE_BROWSING_KEY:
        return {'available': False, 'message': 'API key not configured'}
    
    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_KEY}"
    payload = {
        "client": {"clientId": "scam-detector", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    
    try:
        response = requests.post(api_url, json=payload, timeout=5)
        if response.status_code == 200:
            result = response.json()
            if result.get('matches'):
                return {'available': True, 'is_malicious': True, 'threat_type': result['matches'][0].get('threatType')}
            return {'available': True, 'is_malicious': False}
    except:
        pass
    return {'available': False, 'message': 'API check failed'}


def detect_url(url, use_api=True):
    """Comprehensive URL detection"""
    result = {
        'url': url,
        'is_scam': None,
        'confidence': 0,
        'explanations': {'en': {'title': '', 'reasons': [], 'advice': ''}, 'hi': {'title': '', 'reasons': [], 'advice': ''}},
        'real_url': None,
        'details': {}
    }
    
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    
    # 1. Check MongoDB Phishing Dataset FIRST (highest priority)
    in_phishing_dataset = check_phishing_dataset(url)
    result['details']['phishing_dataset_check'] = {
        'checked': True,
        'found_in_dataset': in_phishing_dataset
    }
    
    # 2. ML Score
    ml_result = calculate_ml_score(url)
    result['details']['ml_analysis'] = ml_result
    
    # 3. Homograph Detection
    homograph_result = detect_homograph_attack(url)
    result['details']['homograph_check'] = homograph_result
    
    # 4. Google API
    if use_api and GOOGLE_SAFE_BROWSING_KEY:
        api_result = check_google_safe_browsing(url)
        result['details']['api_check'] = api_result
        if api_result.get('available') and api_result.get('is_malicious'):
            result['is_scam'] = True
            result['confidence'] = 0.95
    
    # 5. Determine result - Prioritize phishing dataset match
    if in_phishing_dataset:
        result['is_scam'] = True
        result['confidence'] = 0.99
    elif result['is_scam'] is None:
        # Combine ML and homograph scores
        combined_score = ml_result['score'] + homograph_result['risk_score']
        if combined_score >= 60:
            result['is_scam'] = True
            result['confidence'] = min(0.9, ml_result['confidence'] + 0.2)
        elif combined_score <= 30:
            result['is_scam'] = False
            result['confidence'] = ml_result['confidence']
        else:
            result['is_scam'] = None
            result['confidence'] = ml_result['confidence']
    
    # 6. Generate explanation
    result['explanations'] = generate_explanation(result['is_scam'], ml_result, homograph_result)
    
    # 7. Add phishing dataset info to explanation if found
    if in_phishing_dataset:
        result['explanations']['en']['reasons'].insert(0, "Found in known PHISHING URL database!")
        result['explanations']['hi']['reasons'].insert(0, "ज्ञात फिशिंग URL डेटाबेस में पाया गया!")
    
    # 8. Suggest real URL
    suggestion = suggest_real_url(url)
    if suggestion:
        result['real_url'] = {'name': suggestion['brand'], 'url': suggestion['real_url']}
    
    return result


def generate_explanation(is_scam, ml_result, homograph_result):
    """Generate explanations"""
    explanations = {'en': {'title': '', 'reasons': [], 'advice': ''}, 'hi': {'title': '', 'reasons': [], 'advice': ''}}
    
    if is_scam is True:
        explanations['en']['title'] = '⚠️ This URL is likely a SCAM or PHISHING!'
        explanations['hi']['title'] = '⚠️ यह URL संभवतः एक घोटाला है!'
        
        explanations['en']['reasons'].append(f"Risk Score: {ml_result.get('score', 0)}/100")
        explanations['hi']['reasons'].append(f"जोखिम स्कोर: {ml_result.get('score', 0)}/100")
        
        # Add homograph findings
        for finding in homograph_result.get('findings', [])[:3]:
            explanations['en']['reasons'].append(finding)
        
        explanations['en']['advice'] = "⚠️ Do NOT click this link! This may be a phishing attempt."
        explanations['hi']['advice'] = "⚠️ इस लिंक पर क्लिक न करें! यह फिशिंग प्रयास हो सकता है।"
        
    elif is_scam is False:
        explanations['en']['title'] = '✅ This URL appears to be SAFE'
        explanations['hi']['title'] = '✅ यह URL सुरक्षित प्रतीत होता है'
        explanations['en']['reasons'].append(f"Risk Score: {ml_result.get('score', 0)}/100")
        explanations['hi']['reasons'].append(f"जोखिम स्कोर: {ml_result.get('score', 0)}/100")
        explanations['en']['advice'] = "This URL appears safe. Always stay cautious."
        explanations['hi']['advice'] = "यह URL सुरक्षित प्रतीत होता है। हमेशा सावधान रहें।"
    else:
        explanations['en']['title'] = '⚡ This URL has UNCERTAIN safety'
        explanations['hi']['title'] = '⚡ इस URL की सुरक्षा अनिश्चित है'
        explanations['en']['reasons'].append(f"Risk Score: {ml_result.get('score', 0)}/100")
        explanations['hi']['reasons'].append(f"जोखिम स्कोर: {ml_result.get('score', 0)}/100")
        explanations['en']['advice'] = "Be cautious with this URL."
        explanations['hi']['advice'] = "इस URL के साथ सावधान रहें।"
    
    return explanations


def find_legitimate_url(text):
    """Find legitimate URL from text"""
    text_lower = text.lower()
    for key, legit_info in LEGITIMATE_URLS.items():
        if key in text_lower:
            return legit_info
    return None


# Test
if __name__ == "__main__":
    test_urls = [
        "http://sb1.com/login",
        "http://paypa1-verify.com",
        "http://fake-ldbi.com",
        "https://www.sbi.co.in",
        "http://arnazon.com",
    ]
    
    print("=" * 60)
    print("URL Detection with Homograph Attack Detection")
    print("=" * 60)
    
    for url in test_urls:
        print(f"\nTesting: {url}")
        result = detect_url(url)
        print(f"Result: {'SCAM' if result['is_scam'] else 'SAFE' if result['is_scam'] is False else 'UNCERTAIN'}")
        print(f"Confidence: {result['confidence']:.2%}")
        print(f"Reasons: {result['explanations']['en']['reasons']}")
        if result['real_url']:
            print(f"Real URL: {result['real_url']}")
