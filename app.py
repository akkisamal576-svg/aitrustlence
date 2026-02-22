from flask import Flask, render_template, request, jsonify, session, redirect, url_for
import re
from PIL import Image
import mongodb as database
import url_detector

app = Flask(__name__)
app.secret_key = 'trustlens_secret_key_2024'

# Initialize database on startup
database.init_mongodb()

# =============================
# RISK LEVEL, ATTACK TYPE, ACTION TAKEN HELPERS
# =============================

def get_risk_level(is_scam, confidence):
    """Determine risk level based on scam detection result"""
    if is_scam is True:
        if confidence >= 0.8:
            return "Malicious"
        else:
            return "Suspicious"
    elif is_scam is False:
        return "Safe"
    else:
        return "Suspicious"

def get_attack_type(data, detection_type='text'):
    """Determine attack type based on detection details"""
    attack_types = []
    
    # Get details from the result
    details = data.get('details', {})
    
    # Check for homograph attack
    homograph = details.get('homograph_check', {})
    if homograph.get('is_homograph'):
        findings = homograph.get('findings', [])
        if any('character substitution' in f.lower() for f in findings):
            attack_types.append("Homoglyph Attack")
        if any('digit' in f.lower() for f in findings):
            attack_types.append("Number Substitution")
    
    # Check for phishing dataset
    phishing_check = details.get('phishing_dataset_check', {})
    if phishing_check.get('found_in_dataset'):
        attack_types.append("Known Phishing URL")
    
    # Check ML analysis reasons
    ml_analysis = details.get('ml_analysis', {})
    ml_reasons = ml_analysis.get('reasons', [])
    
    if any('has_ip' in r for r in ml_reasons):
        attack_types.append("IP Address URL")
    if any('has_suspicious_tld' in r for r in ml_reasons):
        attack_types.append("Suspicious TLD")
    if any('has_login' in r or 'has_verify' in r or 'has_secure' in r for r in ml_reasons):
        attack_types.append("Fake Login Page")
    if any('has_paypal' in r or 'has_amazon' in r for r in ml_reasons):
        attack_types.append("Brand Impersonation")
    if any('has_bank' in r for r in ml_reasons):
        attack_types.append("Bank Phishing")
    
    # For text detection - check reasons from keywords
    if detection_type == 'text':
        explanation = data.get('explanation', '')
        if 'scam' in explanation.lower() or 'urgent' in explanation.lower():
            attack_types.append("Scam Message")
        if 'phishing' in explanation.lower():
            attack_types.append("Phishing Attempt")
        if 'lottery' in explanation.lower() or 'prize' in explanation.lower():
            attack_types.append("Lottery/ Prize Scam")
        if 'otp' in explanation.lower() or 'otp' in explanation.lower():
            attack_types.append("OTP Theft")
    
    # For image detection
    if detection_type == 'image':
        explanation = data.get('explanation', '')
        if 'resolution' in explanation.lower():
            attack_types.append("Low Quality Fake")
        if 'ratio' in explanation.lower():
            attack_types.append("Suspicious Image")
    
    # If no specific attack type found but it's a scam
    if not attack_types:
        if data.get('is_scam'):
            attack_types.append("Potential Scam")
    
    return " + ".join(attack_types) if attack_types else "Unknown"

def get_action_taken(is_scam, confidence):
    """Determine action taken based on detection result"""
    if is_scam is True:
        if confidence >= 0.8:
            return "Blocked for user safety"
        else:
            return "Warning issued"
    elif is_scam is False:
        return "Allowed"
    else:
        return "Warning issued - uncertain result"

# =============================
# SCAM KEYWORDS
# =============================
SCAM_KEYWORDS = [
    'urgent','immediately','act now','limited time',
    'congratulations','you won','claim your prize',
    'free money','investment opportunity','make money fast',
    'verify account','bank details','credit card','otp',
    'click here','login now','update payment',
    'lottery','inheritance','nigerian prince'
]

SUSPICIOUS_URL_PATTERNS = [
    r'\.xyz', r'\.top', r'\.click', r'\.linkk',
    r'paypal-secure', r'facebook-login',
    r'\d{4,}'
]

# =============================
# LEGITIMATE URLS DATABASE
# =============================
LEGITIMATE_URLS = {
    # Indian Banks
    'sbi': {'name': 'State Bank of India', 'url': 'https://www.sbi.co.in'},
    'hdfc': {'name': 'HDFC Bank', 'url': 'https://www.hdfcbank.com'},
    'icici': {'name': 'ICICI Bank', 'url': 'https://www.icicibank.com'},
    'axis': {'name': 'Axis Bank', 'url': 'https://www.axisbank.com'},
    'kotak': {'name': 'Kotak Bank', 'url': 'https://www.kotak.com'},
    'bank of baroda': {'name': 'Bank of Baroda', 'url': 'https://www.bankofbaroda.in'},
    'pnb': {'name': 'Punjab National Bank', 'url': 'https://www.pnbindia.in'},
    'canara': {'name': 'Canara Bank', 'url': 'https://www.canarabank.com'},
    'idbi': {'name': 'IDBI Bank', 'url': 'https://www.idbibank.com'},
    'union bank': {'name': 'Union Bank of India', 'url': 'https://www.unionbankofindia.co.in'},
    'bank of india': {'name': 'Bank of India', 'url': 'https://www.bankofindia.co.in'},
    'central bank': {'name': 'Central Bank of India', 'url': 'https://www.centralbankofindia.co.in'},
    'yes bank': {'name': 'Yes Bank', 'url': 'https://www.yesbank.in'},
    'federal bank': {'name': 'Federal Bank', 'url': 'https://www.federalbank.co.in'},
    
    # U.S. Banks
    'chase': {'name': 'Chase Bank', 'url': 'https://www.chase.com'},
    'bank of america': {'name': 'Bank of America', 'url': 'https://www.bankofamerica.com'},
    'wells fargo': {'name': 'Wells Fargo', 'url': 'https://www.wellsfargo.com'},
    'citi': {'name': 'Citibank', 'url': 'https://www.citi.com'},
    'capital one': {'name': 'Capital One', 'url': 'https://www.capitalone.com'},
    
    # Payment Apps
    'paytm': {'name': 'Paytm', 'url': 'https://paytm.com'},
    'phonepe': {'name': 'PhonePe', 'url': 'https://www.phonepe.com'},
    'gpay': {'name': 'Google Pay', 'url': 'https://pay.google.com'},
    'paypal': {'name': 'PayPal', 'url': 'https://www.paypal.com'},
    'stripe': {'name': 'Stripe', 'url': 'https://stripe.com'},
    'razorpay': {'name': 'Razorpay', 'url': 'https://razorpay.com'},
    
    # E-commerce
    'amazon': {'name': 'Amazon', 'url': 'https://www.amazon.in'},
    'flipkart': {'name': 'Flipkart', 'url': 'https://www.flipkart.com'},
    'myntra': {'name': 'Myntra', 'url': 'https://www.myntra.com'},
    'snapdeal': {'name': 'Snapdeal', 'url': 'https://www.snapdeal.com'},
    'ebay': {'name': 'eBay', 'url': 'https://www.ebay.com'},
    'walmart': {'name': 'Walmart', 'url': 'https://www.walmart.com'},
    
    # Job Portals
    'naukri': {'name': 'Naukri.com', 'url': 'https://www.naukri.com'},
    'indeed': {'name': 'Indeed', 'url': 'https://www.indeed.com'},
    'linkedin': {'name': 'LinkedIn', 'url': 'https://www.linkedin.com'},
    'glassdoor': {'name': 'Glassdoor', 'url': 'https://www.glassdoor.com'},
    'monster': {'name': 'Monster', 'url': 'https://www.monsterindia.com'},
    
    # Social Media
    'facebook': {'name': 'Facebook', 'url': 'https://www.facebook.com'},
    'instagram': {'name': 'Instagram', 'url': 'https://www.instagram.com'},
    'twitter': {'name': 'X (Twitter)', 'url': 'https://twitter.com'},
    'whatsapp': {'name': 'WhatsApp', 'url': 'https://www.whatsapp.com'},
    'telegram': {'name': 'Telegram', 'url': 'https://telegram.org'},
    
    # Tech Companies
    'google': {'name': 'Google', 'url': 'https://www.google.com'},
    'microsoft': {'name': 'Microsoft', 'url': 'https://www.microsoft.com'},
    'apple': {'name': 'Apple', 'url': 'https://www.apple.com'},
    'netflix': {'name': 'Netflix', 'url': 'https://www.netflix.com'},
    'youtube': {'name': 'YouTube', 'url': 'https://www.youtube.com'},
    
    # Government (India)
    'aadhaar': {'name': 'UIDAI Aadhaar', 'url': 'https://uidai.gov.in'},
    'pan': {'name': 'NSDL PAN', 'url': 'https://www.tin-nsdl.com'},
    'income tax': {'name': 'Income Tax India', 'url': 'https://www.incometax.gov.in'},
    'gst': {'name': 'GST Portal', 'url': 'https://www.gst.gov.in'},
    'digilocker': {'name': 'DigiLocker', 'url': 'https://www.digilocker.gov.in'},
    
    # Telecom
    'jio': {'name': 'Jio', 'url': 'https://www.jio.com'},
    'airtel': {'name': 'Airtel', 'url': 'https://www.airtel.in'},
    'vi': {'name': 'Vodafone Idea', 'url': 'https://www.vi.in'},
    'bsnl': {'name': 'BSNL', 'url': 'https://www.bsnl.co.in'},
}

def find_real_url(text):
    text_lower = text.lower()
    for key, legit_info in LEGITIMATE_URLS.items():
        if key in text_lower:
            return legit_info
    return None

# =============================
# EXPLANATIONS
# =============================
EXPLANATIONS = {
    'scam': {
        'en': {
            'title': 'This content appears to be a SCAM',
            'advice': 'Do not click any links, do not share personal information.'
        },
        'hi': {
            'title': 'यह सामग्री एक घोटाला प्रतीत होती है',
            'advice': 'कोई भी लिंक पर क्लिक न करें, पैसे न भेजें।'
        }
    },
    'safe': {
        'en': {
            'title': 'This content appears to be SAFE',
            'advice': 'Always stay cautious and verify the sender.'
        },
        'hi': {
            'title': 'यह सामगी सुरक्षित प्रतीत होती है',
            'advice': 'हमेशा सावधान रहें।'
        }
    },
    'image_scam': {
        'en': {
            'title': 'This image appears to be SUSPICIOUS',
            'advice': 'Do not trust this image.'
        },
        'hi': {
            'title': 'यह छवि संदिग्ध प्रतीत होती है',
            'advice': 'इस छवि पर भरोसा न करें।'
        }
    },
    'image_safe': {
        'en': {
            'title': 'This image appears to be SAFE',
            'advice': 'Always verify the source.'
        },
        'hi': {
            'title': 'यह छवि सुरक्षित प्रतीत होती है',
            'advice': 'हमेशा स्रोत सत्यापित करें।'
        }
    }
}

def generate_explanation(is_scam, reasons, detection_type='text'):
    result = {
        'en': {'reasons': reasons, 'title': '', 'advice': ''},
        'hi': {'reasons': reasons, 'title': '', 'advice': ''}
    }
    
    if detection_type == 'text':
        if is_scam:
            result['en']['title'] = EXPLANATIONS['scam']['en']['title']
            result['hi']['title'] = EXPLANATIONS['scam']['hi']['title']
            result['en']['advice'] = EXPLANATIONS['scam']['en']['advice']
            result['hi']['advice'] = EXPLANATIONS['scam']['hi']['advice']
        else:
            result['en']['title'] = EXPLANATIONS['safe']['en']['title']
            result['hi']['title'] = EXPLANATIONS['safe']['hi']['title']
            result['en']['advice'] = EXPLANATIONS['safe']['en']['advice']
            result['hi']['advice'] = EXPLANATIONS['safe']['hi']['advice']
    else:
        if is_scam:
            result['en']['title'] = EXPLANATIONS['image_scam']['en']['title']
            result['hi']['title'] = EXPLANATIONS['image_scam']['hi']['title']
            result['en']['advice'] = EXPLANATIONS['image_scam']['en']['advice']
            result['hi']['advice'] = EXPLANATIONS['image_scam']['hi']['advice']
        else:
            result['en']['title'] = EXPLANATIONS['image_safe']['en']['title']
            result['hi']['title'] = EXPLANATIONS['image_safe']['hi']['title']
            result['en']['advice'] = EXPLANATIONS['image_safe']['en']['advice']
            result['hi']['advice'] = EXPLANATIONS['image_safe']['hi']['advice']
    
    return result

# =============================
# AUTHENTICATION DECORATOR
# =============================
def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

# =============================
# PAGES
# =============================
@app.route("/")
def home():
    return render_template("index.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/awareness")
def awareness():
    return render_template("awareness.html")

@app.route("/howitworks")
def howitworks():
    return render_template("howitworks.html")

@app.route("/detect")
def detect():
    return render_template("detect.html")

@app.route("/analyze")
def analyze():
    return render_template("analyze.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")
        
        result = database.login_user(email, password)
        
        if result["success"]:
            session['user_id'] = result["user"]["id"]
            session['username'] = result["user"]["username"]
            session['email'] = result["user"]["email"]
            session['role'] = result["user"]["role"]
            
            # Check if it's an AJAX request
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                if result["user"]["role"] == "admin":
                    return jsonify({"success": True, "redirect": url_for('admin')})
                return jsonify({"success": True, "redirect": url_for('dashboard')})
            
            if result["user"]["role"] == "admin":
                return redirect(url_for('admin'))
            return redirect(url_for('dashboard'))
        else:
            # Check if it's an AJAX request
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({"success": False, "message": result["message"]})
            return render_template("login.html", error=result["message"])
    
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username")
        email = request.form.get("email")
        password = request.form.get("password")
        
        result = database.register_user(username, email, password)
        
        if result["success"]:
            return redirect(url_for('login'))
        else:
            return render_template("register.html", error=result["message"])
    
    return render_template("register.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for('home'))

@app.route("/dashboard")
def dashboard():
    stats = database.get_scan_stats()
    return render_template("dashboard.html", stats=stats)

@app.route("/review")
def review():
    return render_template("review.html")

@app.route("/explanation")
def explanation():
    return render_template("explanation.html")

# =============================
# ADMIN ROUTES
# =============================
@app.route("/admin")
@admin_required
def admin():
    users = database.get_all_users()
    scans = database.get_all_scans(50)
    stats = database.get_scan_stats()
    return render_template("admin.html", users=users, scans=scans, stats=stats)

@app.route("/admin/delete-user/<int:user_id>")
@admin_required
def delete_user(user_id):
    database.delete_user(user_id)
    return redirect(url_for('admin'))

@app.route("/admin/delete-scan/<int:scan_id>")
@admin_required
def delete_scan(scan_id):
    database.delete_scan(scan_id)
    return redirect(url_for('admin'))

@app.route("/admin/clear-scans")
@admin_required
def clear_scans():
    database.clear_all_scans()
    return redirect(url_for('admin'))

# =============================
# API TEXT DETECTION (Advanced with URL Detection)
# =============================
@app.route("/api/detect", methods=["POST"])
def api_detect():
    data = request.get_json()
    text = data.get("text", "")
    original_text = text

    if not text:
        return jsonify({
            "is_scam": False,
            "confidence": 0,
            "explanation": "No input provided",
            "explanations": {
                "en": {"title": "No input provided", "reasons": [], "advice": ""},
                "hi": {"title": "कोई इनपुट नहीं दिया गया", "reasons": [], "advice": ""}
            },
            "real_url": None
        })

    text_lower = text.lower()
    
    # Check if input contains a URL - use advanced URL detector
    url_match = re.search(r'https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9]+\.[a-zA-Z]{2,}[/\S]*', text_lower)
    
    if url_match:
        # Use advanced URL detector with MongoDB phishing dataset
        url = url_match.group(0)
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        result = url_detector.detect_url(url, use_api=True)
        
        # Save to database
        user_id = session.get('user_id')
        database.save_scan(
            scan_type='url',
            content=url,
            is_scam=result['is_scam'] if result['is_scam'] is not None else False,
            confidence=result['confidence'],
            explanation=result['explanations']['en'].get('title', ''),
            real_url=result['real_url']['url'] if result['real_url'] else None,
            user_id=user_id
        )
        
        return jsonify(result)
    
    # Text message detection (keyword + homograph check)
    scam_score = 0
    reasons = []

    for word in SCAM_KEYWORDS:
        if word in text_lower:
            scam_score += 15
            reasons.append(word)

    for pattern in SUSPICIOUS_URL_PATTERNS:
        if re.search(pattern, text_lower):
            scam_score += 20
            reasons.append("Suspicious URL pattern")
            break

    if "http:" in text_lower:
        scam_score += 10
        reasons.append("Insecure HTTP")

    if "!!" in text_lower:
        scam_score += 10
        reasons.append("Too many exclamation marks")

    # Check for homograph attacks in URLs found in text
    urls_in_text = re.findall(r'https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9]+\.[a-zA-Z]{2,}[/\S]*', text_lower)
    for url in urls_in_text:
        try:
            homograph_result = url_detector.detect_homograph_attack(url)
            if homograph_result.get('is_homograph'):
                scam_score += homograph_result.get('risk_score', 0)
                reasons.extend(homograph_result.get('findings', [])[:2])
        except:
            pass

    confidence = min(scam_score / 100, 1.0)
    is_scam = scam_score >= 30

    explanations = generate_explanation(is_scam, reasons, 'text')
    
    real_url = None
    if is_scam:
        real_url = find_real_url(original_text)

    user_id = session.get('user_id')
    real_url_value = real_url['url'] if real_url else None
    database.save_scan(
        scan_type='text',
        content=original_text,
        is_scam=is_scam,
        confidence=confidence,
        explanation=", ".join(reasons) if reasons else "No suspicious signals",
        real_url=real_url_value,
        user_id=user_id
    )

    # Add new fields
    risk_level = get_risk_level(is_scam, confidence)
    attack_type = get_attack_type({"is_scam": is_scam, "explanation": ", ".join(reasons) if reasons else "No suspicious signals"}, 'text')
    action_taken = get_action_taken(is_scam, confidence)

    return jsonify({
        "is_scam": is_scam,
        "confidence": confidence,
        "explanation": ", ".join(reasons) if reasons else "No suspicious signals",
        "explanations": explanations,
        "real_url": real_url,
        "risk_level": risk_level,
        "attack_type": attack_type,
        "action_taken": action_taken
    })

# =============================
# API IMAGE DETECTION
# =============================
@app.route("/api/detect-image", methods=["POST"])
def api_detect_image():
    if "image" not in request.files:
        return jsonify({
            "is_scam": False,
            "confidence": 0,
            "explanation": "No image uploaded",
            "explanations": {
                "en": {"title": "No image uploaded", "reasons": [], "advice": ""},
                "hi": {"title": "कोई छवि अपलोड नहीं की गई", "reasons": [], "advice": ""}
            },
            "real_url": None
        })

    file = request.files["image"]
    image = Image.open(file.stream)

    width, height = image.size
    ratio = width / height

    score = 0
    reasons = []

    if width < 100 or height < 100:
        score += 20
        reasons.append("Low resolution")

    if ratio > 5 or ratio < 0.2:
        score += 15
        reasons.append("Strange aspect ratio")

    confidence = min(score / 100, 1.0)
    is_scam = score >= 40

    explanations = generate_explanation(is_scam, reasons, 'image')

    # Save to database (with user_id if logged in)
    user_id = session.get('user_id')
    database.save_scan(
        scan_type='image',
        content=file.filename,
        is_scam=is_scam,
        confidence=confidence,
        explanation=", ".join(reasons) if reasons else "No anomalies found",
        user_id=user_id
    )

    return jsonify({
        "is_scam": is_scam,
        "confidence": confidence,
        "explanation": ", ".join(reasons) if reasons else "No anomalies found",
        "explanations": explanations,
        "real_url": None
    })

# =============================
# API: CHECK LOGIN STATUS
# =============================
@app.route("/api/check-login", methods=["GET"])
def check_login():
    """Check if user is logged in"""
    if 'user_id' in session:
        return jsonify({
            "logged_in": True,
            "user": {
                "id": session.get("user_id"),
                "username": session.get("username"),
                "email": session.get("email"),
                "role": session.get("role")
            }
        })
    else:
        return jsonify({
            "logged_in": False,
            "user": None
        })

# =============================
# API: URL DETECTION (ML + API)
# =============================
@app.route("/api/detect-url", methods=["POST"])
def api_detect_url():
    """Detect if a URL is malicious using ML and/or Google Safe Browsing API"""
    data = request.get_json()
    url = data.get("url", "")
    
    if not url:
        return jsonify({
            "is_scam": False,
            "confidence": 0,
            "explanation": "No URL provided",
            "explanations": {
                "en": {"title": "No URL provided", "reasons": [], "advice": ""},
                "hi": {"title": "कोई URL नहीं दिया गया", "reasons": [], "advice": ""}
            },
            "real_url": None
        })
    
    # Use the URL detector module
    result = url_detector.detect_url(url, use_api=True)
    
    # Save to database
    user_id = session.get('user_id')
    database.save_scan(
        scan_type='url',
        content=url,
        is_scam=result['is_scam'] if result['is_scam'] is not None else False,
        confidence=result['confidence'],
        explanation=result['explanations']['en'].get('title', ''),
        real_url=result['real_url']['url'] if result['real_url'] else None,
        user_id=user_id
    )
    
    return jsonify(result)

# =============================
# RUN
# =============================
if __name__ == "__main__":
    app.run(debug=True)
